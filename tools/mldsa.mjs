#!/usr/bin/env node
// ML-DSA-44 helper for Foundry ffi tests (FIPS 204, pure, empty context).
//   node mldsa.mjs pk   <seedHex32>            -> 0x<1312-byte public key>
//   node mldsa.mjs blob <seedHex32>            -> 0x<20,545-byte prepared key blob>
//   node mldsa.mjs sign <seedHex32> <msgHex>   -> 0x<2420-byte signature>
// Test and testnet only. Pass env:NAME instead of a seed to keep it out of argv.
// Real keys live in the DQS vault.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const hex = (u8) => '0x' + Buffer.from(u8).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));

const [cmd, seedArg, msgHex] = process.argv.slice(2);
// "env:NAME" reads the seed from an environment variable instead of argv.
const seedHex = seedArg.startsWith('env:') ? process.env[seedArg.slice(4)] ?? '' : seedArg;
const seed = bytes(seedHex);
if (seed.length !== 32) throw new Error('seed must be 32 bytes');
const { publicKey, secretKey } = ml_dsa44.keygen(seed);

if (cmd === 'pk') {
  process.stdout.write(hex(publicKey));
} else if (cmd === 'blob') {
  const prepare = join(here, '..', 'lib', 'evm-ml-dsa-verifier', 'prepare', 'prepare.py');
  const out = execFileSync('python3', ['-I', prepare], {
    input: Buffer.from(publicKey).toString('hex'),
  }).toString().trim();
  process.stdout.write('0x' + out.replace(/^0x/, ''));
} else if (cmd === 'sign') {
  const sig = ml_dsa44.sign(bytes(msgHex), secretKey);
  if (!ml_dsa44.verify(sig, bytes(msgHex), publicKey)) throw new Error('self-check failed');
  process.stdout.write(hex(sig));
} else {
  throw new Error('usage: pk|blob|sign <seedHex32> [msgHex]');
}
