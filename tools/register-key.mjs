#!/usr/bin/env node
// Key registration check for DQSValidator (implements lib/evm-ml-dsa-verifier/docs/SAFETY.md §3.1).
//
//   node register-key.mjs --seed-file <path> [--pk <pk hex>]   preferred: KeyGen-seed binding (complete)
//   <seed source> | node register-key.mjs --seed-stdin [--pk <pk hex>]
//   node register-key.mjs --pk <pk hex> --pk-only              fallback: degeneracy floor only
//
// The seed is never accepted as a command-line argument: argv shows up in shell history and
// process listings. The seed file must be readable by its owner only (chmod 600).
//
// Prints JSON: { criterion, pk, tr, blob, blobCodehash }. Deploy `blob` as raw code, then
// confirm on-chain EXTCODEHASH == blobCodehash before passing it to onInstall / setPqKey.
// Never commit or log a real seed; run this offline for production keys.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const toHex = (u8) => '0x' + Buffer.from(u8).toString('hex');
const fromHex = (h) => {
  const s = h.replace(/^0x/, '');
  if (!/^[0-9a-fA-F]*$/.test(s) || s.length % 2) throw new Error('bad hex');
  return Uint8Array.from(Buffer.from(s, 'hex'));
};
const fail = (m) => { console.error('REJECTED: ' + m); process.exit(1); };

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
if (args.includes('--seed')) fail('--seed <hex> is not accepted; use --seed-file or --seed-stdin');
let seedHex;
if (args.includes('--seed-stdin')) {
  seedHex = readFileSync(0, 'utf8').trim();
} else if (opt('--seed-file')) {
  const path = opt('--seed-file');
  if ((statSync(path).mode & 0o077) !== 0) fail(`${path} is readable by others; chmod 600 it first`);
  seedHex = readFileSync(path, 'utf8').trim();
}
const pkHex = opt('--pk');
const pkOnly = args.includes('--pk-only');

const PK_LEN = 1312, Q = 8380417, D = 13, GAMMA2 = (Q - 1) / 88;

let pk, criterion;
if (seedHex) {
  const xi = fromHex(seedHex);
  if (xi.length !== 32) fail('seed must be exactly 32 bytes');
  pk = ml_dsa44.keygen(xi).publicKey; // FIPS 204 Algorithm 1 from xi
  if (pkHex) {
    const given = fromHex(pkHex);
    if (given.length !== PK_LEN) fail(`pk must be exactly ${PK_LEN} bytes, got ${given.length}`); // (5)
    if (Buffer.compare(Buffer.from(given), Buffer.from(pk)) !== 0) fail('pk does not match KeyGen(seed)'); // (2)(ii)
  }
  criterion = 'seed-binding';
} else if (pkHex && pkOnly) {
  pk = fromHex(pkHex);
  if (pk.length !== PK_LEN) fail(`pk must be exactly ${PK_LEN} bytes, got ${pk.length}`); // (5)
  criterion = 'degeneracy-floor-only';
} else {
  fail('give --seed-file / --seed-stdin (preferred) or --pk with --pk-only');
}

// (2)(i) centered-lift floor, applied to every key as a hard minimum.
const t1Bytes = pk.slice(32); // pk = rho(32) || SimpleBitPack(t1, 10 bits), 4 x 256 coeffs
let big = 0;
for (let i = 0; i < 1024; i += 4) {
  const b = t1Bytes.slice((i / 4) * 5, (i / 4) * 5 + 5);
  const vals = [
    b[0] | ((b[1] & 0x03) << 8),
    (b[1] >> 2) | ((b[2] & 0x0f) << 6),
    (b[2] >> 4) | ((b[3] & 0x3f) << 4),
    (b[3] >> 6) | (b[4] << 2),
  ];
  for (const v of vals) {
    let t = (v << D) % Q; // v < 1024 so v << 13 fits in 2^23
    if (t > Q >> 1) t -= Q;
    if (Math.abs(t) > GAMMA2) big++;
  }
}
if (big < 512) fail(`degenerate key: only ${big}/1024 t1 coefficients have a large centered lift`);

// (1)(4)(7) blob must be exactly prepare(pk): canonical coefficients and the 0x00 EIP-3541 prefix.
const prepare = join(here, '..', 'lib', 'evm-ml-dsa-verifier', 'prepare', 'prepare.py');
const blobHex = execFileSync('python3', ['-I', prepare], { input: Buffer.from(pk).toString('hex') })
  .toString().trim().replace(/^0x/, '');
const blob = fromHex(blobHex);
if (blob.length !== 20545 || blob[0] !== 0x00) fail('prepare() output has the wrong shape');

const tr = shake256(pk, { dkLen: 64 }); // (3)(4) de-duplicate on tr / pk, never on the blob
console.log(JSON.stringify({
  criterion,
  pk: toHex(pk),
  tr: toHex(tr),
  blob: toHex(blob),
  blobCodehash: toHex(keccak_256(blob)),
}, null, 2));
