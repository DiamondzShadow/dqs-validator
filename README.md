# DQS Validator

**Diamondz Quantum Shield**: an ERC-7579 validator module that makes every smart-account operation need two signatures:

1. **ECDSA from a one-time key.** The owner's hardware wallet signs with an address that has never signed before. The module swaps in the next address in the same operation, so a revealed public key stops controlling the account as soon as the operation lands.
2. **ML-DSA-44 (FIPS 204) from the account's post-quantum key**, held by the DQS vault and released after a ring check.

It runs on ZeroDev Kernel accounts today and is built to run on Safe through the ERC-7579 adapter.

> **Status: UNAUDITED research code.** It depends on the Fireblocks Labs ML-DSA-44 verifier, which is also unaudited. Do not hold real funds behind it until both are audited.

## How it works

| Piece | What it does |
| --- | --- |
| `validateUserOp` | Checks both signatures over `approvalDigest(account, userOpHash, nextSigner)` (EIP-712), then rotates the ECDSA signer to `nextSigner`. Rotation happens during validation, so it holds even if execution reverts. |
| Signature format | `userOp.signature = abi.encode(address nextSigner, bytes ecdsaSig65, bytes mldsaSig2420)` |
| ERC-1271 | Always refused. An off-chain ECDSA signature would reveal a key that can't be rotated out in a view call. |
| Quantum Lockdown | `lock(account)` by the account or its guardian blocks every operation. `requestUnlock` needs a fresh hybrid signature, rotates the signer, can replace the guardian, and starts a 1-hour to 30-day wait. `finalizeUnlock` ends it. The guardian can cancel by locking again. |
| Post-quantum key | Stored as a prepared key blob contract and pinned by code hash at install, then re-checked on every use. |
| Configuration | `setGuardian`, `setUnlockDelay` and `setPqKey` are callable only by the account itself, and not while locked. |

### EIP-712

- Domain: `name "DQS Validator"`, `version "1"`, `chainId`, `verifyingContract` = this module.
- `DQSApproval(address account,bytes32 userOpHash,address nextSigner)`
- `DQSUnlock(address account,uint64 nonce,address nextSigner,address newGuardian)`

The ML-DSA signature covers the same 32-byte digest as the message (pure ML-DSA, empty context), which is what Google Cloud KMS and standard libraries produce.

## Gas (local, Prague)

| Measurement | Gas |
| --- | --- |
| `validateUserOp` (hybrid check + rotation) | ~1.24M |
| Kernel v3.3 `handleOps`, one ETH transfer | ~1.49M |
| Publishing one post-quantum key blob (once per key) | ~4.1M (per the verifier README) |

## Registering a post-quantum key

The verifier can be forged against a degenerate key, and a simple proof of possession does not catch it (see `lib/evm-ml-dsa-verifier/docs/SAFETY.md` §3.1). Use the registration tool:

```bash
node tools/register-key.mjs --seed <32-byte KeyGen seed>   # complete check, preferred
node tools/register-key.mjs --pk <1312-byte pk> --pk-only  # weaker fallback, for keys whose seed is gone
```

It re-derives the key from its seed, checks length and degeneracy, builds the blob with the verifier's own `prepare.py`, and prints the code hash to pin at install. **Keep the KeyGen seed.** A vault that discards it, such as a key generated inside Cloud KMS, can only use the weaker fallback.

## Tests

```bash
git submodule update --init --recursive
(cd tools && npm install)
forge test -vv
```

- `test/DQSValidator.t.sol`: 26 unit tests with real ML-DSA-44 signatures (noble) and the real verifier.
- `test/KernelIntegration.t.sol`: DQS as the root validator of a ZeroDev Kernel v3.3 account through the canonical v0.7 EntryPoint.

## Pinned dependencies

| Dependency | Commit |
| --- | --- |
| fireblocks-labs/evm-ml-dsa-verifier | `cca262b537a5ac2ee55efb427e5c61de0308e566` |
| zerodevapp/kernel | `v3.3` (`cd697c7e21715d015e0643af22310a99aa17433b`) |
| @noble/post-quantum (tests and tools) | 0.7.1 |

## Open items before a pilot

- Safe through the ERC-7579 adapter (Safe7579): integration test still to write.
- Deploy scripts for the Keccak helper, verifier, key blob and module; testnet deploy on Arbitrum Sepolia and Robinhood Chain testnet.
- Check that ZeroDev's bundler accepts the ~1.3M verification gas and the validation storage access (ERC-7562).
- Lockdown covers operations that go through DQS only. Accounts with other validators or session keys should not let them call DQS configuration, and need their own lock.
- Vault: generate keys from a stored seed so they pass the complete registration check.
- Audit (planned through the Arbitrum Security Program).
