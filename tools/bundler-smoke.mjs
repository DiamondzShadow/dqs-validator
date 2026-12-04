#!/usr/bin/env node
// Send one DQS-validated user operation through a THIRD-PARTY ERC-4337 bundler (v0.7),
// e.g. Alchemy or ZeroDev, instead of self-bundling. TESTNET ONLY.
//
// Env: BUNDLER_URL, RPC_URL, ACCOUNT (Kernel v3.3 account with DQS as root validator),
//      DQS_VALIDATOR, DQS_ECDSA_SECRET, DQS_PQ_SEED (testnet secrets, never argv).
// Usage: node tools/bundler-smoke.mjs [--dry]
import { createPublicClient, http, encodeFunctionData, encodeAbiParameters, keccak256, concat, toHex, pad, numberToHex, hexToBigInt } from 'viem';
import { privateKeyToAccount, sign, serializeSignature } from 'viem/accounts';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const env = (k) => { const v = process.env[k]; if (!v) throw new Error(`missing env ${k}`); return v; };
const DRY = process.argv.includes('--dry');
const EP = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
const ACCOUNT = env('ACCOUNT');
const DQS = env('DQS_VALIDATOR');
const client = createPublicClient({ transport: http(env('RPC_URL')) });

let rpcId = 1;
async function bundler(method, params) {
  const res = await fetch(env('BUNDLER_URL'), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: rpcId++, method, params }) });
  const j = await res.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error).slice(0, 600)}`);
  return j.result;
}

// One-time key i, same derivation as script/Smoke.s.sol: keccak256(abi.encode(secret, i)) % (2^255 - 1) + 1
const N = (1n << 255n) - 1n;
const keyAt = (i) => {
  const h = hexToBigInt(keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }], [env('DQS_ECDSA_SECRET'), BigInt(i)])));
  return pad(numberToHex((h % N) + 1n), { size: 32 });
};

const dqsAbi = [
  { name: 'getConfig', type: 'function', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'tuple', components: [
    { name: 'ecdsaSigner', type: 'address' }, { name: 'unlockAt', type: 'uint64' }, { name: 'locked', type: 'bool' }, { name: 'pkBlob', type: 'address' },
    { name: 'unlockDelay', type: 'uint64' }, { name: 'guardian', type: 'address' }, { name: 'unlockNonce', type: 'uint64' }, { name: 'pkBlobCodehash', type: 'bytes32' },
    { name: 'pendingGuardian', type: 'address' }, { name: 'guardianChangePending', type: 'bool' }] }] },
  { name: 'approvalDigest', type: 'function', stateMutability: 'view', inputs: [{ type: 'address' }, { type: 'bytes32' }, { type: 'address' }], outputs: [{ type: 'bytes32' }] },
];
const epAbi = [
  { name: 'getNonce', type: 'function', stateMutability: 'view', inputs: [{ type: 'address' }, { type: 'uint192' }], outputs: [{ type: 'uint256' }] },
  { name: 'getUserOpHash', type: 'function', stateMutability: 'view', inputs: [{ type: 'tuple', components: [
    { name: 'sender', type: 'address' }, { name: 'nonce', type: 'uint256' }, { name: 'initCode', type: 'bytes' }, { name: 'callData', type: 'bytes' },
    { name: 'accountGasLimits', type: 'bytes32' }, { name: 'preVerificationGas', type: 'uint256' }, { name: 'gasFees', type: 'bytes32' },
    { name: 'paymasterAndData', type: 'bytes' }, { name: 'signature', type: 'bytes' }] }], outputs: [{ type: 'bytes32' }] },
];
const kernelExecAbi = [{ name: 'execute', type: 'function', stateMutability: 'payable', inputs: [{ type: 'bytes32' }, { type: 'bytes' }], outputs: [] }];

const cfg = await client.readContract({ address: DQS, abi: dqsAbi, functionName: 'getConfig', args: [ACCOUNT] });
let idx = 0;
while (idx < 256 && privateKeyToAccount(keyAt(idx)).address.toLowerCase() !== cfg.ecdsaSigner.toLowerCase()) idx++;
if (idx === 256) throw new Error('current signer not derived from DQS_ECDSA_SECRET');
const next = privateKeyToAccount(keyAt(idx + 1)).address;
console.log(`account ${ACCOUNT}  current key index ${idx}  -> next ${next}`);

const me = privateKeyToAccount(keyAt(idx)).address; // send 1 wei to the current key address (harmless)
const callData = encodeFunctionData({ abi: kernelExecAbi, functionName: 'execute', args: [pad('0x00', { size: 32 }), concat([me, pad(toHex(1n), { size: 32 }), '0x'])] });
const nonce = await client.readContract({ address: EP, abi: epAbi, functionName: 'getNonce', args: [ACCOUNT, 0n] });

const block = await client.getBlock();
let tip = 0n;
try { tip = hexToBigInt(await bundler('rundler_maxPriorityFeePerGas', [])); } catch { tip = 1_000_000n; }
const maxFee = block.baseFeePerGas * 3n + tip;
const dummySig = encodeAbiParameters([{ type: 'address' }, { type: 'bytes' }, { type: 'bytes' }], [next, `0x${'00'.repeat(65)}`, `0x${'00'.repeat(2420)}`]);
const op = {
  sender: ACCOUNT, nonce: toHex(nonce), callData,
  callGasLimit: toHex(100_000n), verificationGasLimit: toHex(1_700_000n), preVerificationGas: toHex(100_000n),
  maxFeePerGas: toHex(maxFee), maxPriorityFeePerGas: toHex(tip), signature: dummySig,
};
// The dummy signature fails the ECDSA check before ML-DSA runs, so the bundler's verification
// estimate is too low; keep our own verificationGasLimit and take PVG / callGas from the bundler.
const est = await bundler('eth_estimateUserOperationGas', [op, EP]);
console.log('bundler estimate', JSON.stringify(est));
op.preVerificationGas = toHex((hexToBigInt(est.preVerificationGas) * 12n) / 10n);
op.callGasLimit = toHex(hexToBigInt(est.callGasLimit) > 100_000n ? hexToBigInt(est.callGasLimit) : 100_000n);

async function signAndCheck() {
  const packed = {
  sender: op.sender, nonce, initCode: '0x', callData,
  accountGasLimits: concat([pad(op.verificationGasLimit, { size: 16 }), pad(op.callGasLimit, { size: 16 })]),
  preVerificationGas: hexToBigInt(op.preVerificationGas),
  gasFees: concat([pad(op.maxPriorityFeePerGas, { size: 16 }), pad(op.maxFeePerGas, { size: 16 })]),
  paymasterAndData: '0x', signature: '0x',
};
  const userOpHash = await client.readContract({ address: EP, abi: epAbi, functionName: 'getUserOpHash', args: [packed] });
  const digest = await client.readContract({ address: DQS, abi: dqsAbi, functionName: 'approvalDigest', args: [ACCOUNT, userOpHash, next] });
  const ecdsaSig = serializeSignature(await sign({ hash: digest, privateKey: keyAt(idx) }));
  const pqSig = execFileSync('node', [join(here, 'mldsa.mjs'), 'sign', 'env:DQS_PQ_SEED', digest]).toString().trim();
  op.signature = encodeAbiParameters([{ type: 'address' }, { type: 'bytes' }, { type: 'bytes' }], [next, ecdsaSig, pqSig]);

  const prefund = (hexToBigInt(op.verificationGasLimit) + hexToBigInt(op.callGasLimit) + hexToBigInt(op.preVerificationGas)) * hexToBigInt(op.maxFeePerGas);
  const bal = await client.getBalance({ address: ACCOUNT });
  console.log(`userOpHash ${userOpHash}  max prefund ${prefund} wei  account balance ${bal} wei`);
  if (bal < prefund) throw new Error('account balance below max prefund; top it up first');
  if (DRY) { console.log('DRY: not sending'); process.exit(0); }

}
await signAndCheck();
let sent;
try { sent = await bundler('eth_sendUserOperation', [op, EP]); }
catch (e) {
  const m = String(e.message).match(/preVerificationGas is \d+ but must be at least (\d+)/);
  const u = String(e.message).match(/replacement underpriced.*currentMaxPriorityFee":"(0x[0-9a-f]+)","currentMaxFee":"(0x[0-9a-f]+)"/);
  if (m) {
    op.preVerificationGas = toHex((BigInt(m[1]) * 115n) / 100n);
    console.log(`bundler wants PVG >= ${m[1]}; retrying with ${hexToBigInt(op.preVerificationGas)}`);
  } else if (u) {
    op.maxPriorityFeePerGas = toHex((hexToBigInt(u[1]) * 125n) / 100n);
    op.maxFeePerGas = toHex((hexToBigInt(u[2]) * 125n) / 100n);
    if (hexToBigInt(op.preVerificationGas) < 250_000n) op.preVerificationGas = toHex(260_000n);
    console.log(`replacing pending op: fees +25% (tip ${hexToBigInt(op.maxPriorityFeePerGas)}, max ${hexToBigInt(op.maxFeePerGas)})`);
  } else throw e;
  await signAndCheck();
  sent = await bundler('eth_sendUserOperation', [op, EP]);
}
console.log('eth_sendUserOperation ->', sent);
for (let t = 0; t < 60; t++) {
  const r = await bundler('eth_getUserOperationReceipt', [sent]);
  if (r) { console.log(`included: tx ${r.receipt.transactionHash}  success=${r.success}  actualGasUsed=${hexToBigInt(r.actualGasUsed)}`); process.exit(r.success ? 0 : 1); }
  await new Promise((res) => setTimeout(res, 3000));
}
throw new Error('not included within 3 minutes');
