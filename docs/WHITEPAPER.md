# Diamondz Quantum Shield: Hybrid Post-Quantum Validation for Smart Accounts

*Whitepaper · Version 1.0 · December 2026*

> **Status.** The contracts described here are live on Arbitrum Sepolia and Robinhood Chain testnet and have not yet been audited. They are intended for testnet use until an audit is complete.

## Abstract

Diamondz Quantum Shield (DQS) is an ERC-7579 validator module that protects smart accounts against both classical and quantum attackers on today's EVM chains. Each user operation carries two signatures over one EIP-712 digest: an ML-DSA-44 signature (FIPS 204), verified on-chain, and an ECDSA signature from a one-time key. During validation the module retires the ECDSA key that signed and installs the next, never-used key, so a public key revealed by signing never controls the account again. A guardian-operated lockdown, a per-account registry of retired keys, and a seed-bound key-registration procedure complete the design. DQS runs on ZeroDev Kernel v3.3 and on Safe through the Safe7579 adapter, and has executed live user operations on two Arbitrum-stack testnets at about 1.45 million gas per operation.

## 1. The threat

### 1.1 What a quantum computer breaks

Shor's algorithm solves the elliptic-curve discrete logarithm problem in polynomial time on a sufficiently large fault-tolerant quantum computer. ECDSA over secp256k1 — the signature scheme behind every Ethereum externally owned account and every Safe owner — depends on that problem being hard. Hash functions such as Keccak-256 lose only a square-root factor of security to Grover's algorithm and remain sound at today's output sizes.

### 1.2 When a key is exposed

An Ethereum address is the last 20 bytes of the Keccak-256 hash of the public key. Until a key signs, an attacker sees only that hash. Any ECDSA signature changes this: `ecrecover` rebuilds the public key from the signature and the signed message. Exposure therefore follows from *any* signature — transactions, Safe co-signatures, token permits and off-chain login messages alike — and it persists for as long as the key keeps authority.

### 1.3 Why it matters now

Post-quantum signature precompiles for Ethereum (EIP-8051 for ML-DSA, EIP-8052 for Falcon) are drafts with no scheduled fork, and Ethereum's broader migration targets roughly 2029. Long-lived keys that control treasuries and administrative roles sign today and will remain exposed through any migration window. DQS gives those accounts a protection path that works on current chains through account abstraction.

## 2. Design goals

1. **Quantum resistance now**, on unmodified EVM chains.
2. **No new single point of failure**: a flaw in either signature scheme alone does not compromise the account.
3. **Minimal exposure**: every classical public key is used for exactly one operation.
4. **Recoverable emergency stop**: a fast lock, with a deliberate and cancellable path back.
5. **Standard integration**: a drop-in ERC-7579 validator for existing smart-account stacks.
6. **Bundler compatibility**: validation follows ERC-7562 storage rules.

## 3. Architecture

### 3.1 Hybrid validation

For a user operation with hash `userOpHash`, the account's signature field is

```
abi.encode(address nextSigner, bytes ecdsaSig, bytes mldsaSig)
```

Both signatures cover the same EIP-712 digest:

```
DQSApproval(address account, bytes32 userOpHash, address nextSigner)
domain: name "DQS Validator", version "1", chainId, verifyingContract
```

Validation succeeds only when

1. `ecdsaSig` (65 bytes, low-s) recovers to the account's current one-time signer;
2. `mldsaSig` (2,420 bytes) verifies against the account's registered ML-DSA-44 public key; and
3. `nextSigner` is non-zero, differs from the current signer, and has never been retired by this account.

Binding `nextSigner` into the signed digest means an observer cannot redirect the rotation to a key of their choosing.

### 3.2 One-time ECDSA keys

On success the module records the current signer as retired and installs `nextSigner`. The rotation happens in the validation phase, so it takes effect even if the operation's execution later reverts. In practice the owner's hardware wallet supplies successive derivation indexes; each index signs once.

The retired-key registry is stored as `mapping(address signer => mapping(address account => bool))`. Keying by signer first places each entry at `keccak256(account ‖ keccak256(signer ‖ slot))`, which ERC-7562 classifies as storage associated with the account, so a standard bundler accepts the write during validation. Retired keys stay retired across uninstall and reinstall.

### 3.3 Post-quantum verification

ML-DSA-44 verification uses the Fireblocks Labs on-chain verifier (MIT), which implements FIPS 204 Algorithm 3 in pure mode with an empty context and accepts standard 2,420-byte signatures. Signatures produced by standard libraries and by cloud key services that implement FIPS 204 verify unchanged.

Each account's public key is published once as a data contract holding a precomputed blob of 20,545 bytes. The module stores the blob address together with its code hash, checks the hash at install, and re-checks it on every verification.

### 3.4 Key registration

The verifier accepts a signature against any well-formed blob, and certain degenerate public keys admit signatures that anyone can produce; a proof of possession does not detect them. DQS therefore registers keys by **seed binding**: the registrant supplies the 32-byte FIPS 204 key-generation seed, the registration tool re-runs key generation, and the derived public key must match byte for byte. The tool also enforces the exact key length, applies a degeneracy floor, builds the blob with the verifier's own preparation routine, and outputs the code hash to pin. Seeds are read from a file restricted to its owner or from standard input, keeping them out of command-line arguments and shell history.

### 3.5 Off-chain signatures

`isValidSignatureWithSender` (ERC-1271) returns the invalid value for every input. An off-chain ECDSA signature would reveal a public key without any opportunity to rotate it, so DQS accounts authorize actions only through user operations.

### 3.6 Quantum Lockdown

| Action | Who | Effect |
| --- | --- | --- |
| `lock` | account or guardian | Every user operation fails; any pending unlock and queued guardian change are cleared |
| `requestUnlock` | anyone relaying a fresh hybrid signature over `DQSUnlock(account, nonce, nextSigner, newGuardian)` | Rotates the signer, queues an optional guardian change, starts a waiting period of 1 hour to 30 days |
| `finalizeUnlock` | anyone, after the waiting period | Unlocks and applies the queued guardian change |

The current guardian keeps the power to cancel until the unlock finalizes, so a party holding both owner keys still waits out the full period under the guardian's watch. The per-account unlock nonce prevents replay of unlock signatures.

### 3.7 Configuration

`setGuardian`, `setUnlockDelay` and `setPqKey` are callable only by the account itself, and only while unlocked. Because the account executes them through a DQS-validated operation, each configuration change carries a hybrid signature.

## 4. Integration

| Account stack | How DQS attaches | Tested |
| --- | --- | --- |
| ZeroDev Kernel v3.3 | Root validator at account creation | End-to-end through the v0.7 EntryPoint; live on two testnets |
| Safe v1.4.1 | Validator installed through Rhinestone's Safe7579 adapter (v1.0.0) | End-to-end on a fork of Arbitrum Sepolia using the deployed contracts |

All shared contracts deploy through the canonical CREATE2 deployer with metadata hashing disabled, giving identical addresses on every chain:

| Contract | Address |
| --- | --- |
| Keccak-f[1600] helper | `0xfc2912073e2427ee346c42ae87943De0E088BB99` |
| ML-DSA-44 verifier | `0x89291D300fd137376920CCA2113F91e57c8A854d` |
| DQSValidator | `0xBBCb6DCf2c49Ee3c636efb0aC158Bc5598e18b4f` |

## 5. Security analysis

### 5.1 Adversaries and outcomes

| Adversary capability | Outcome |
| --- | --- |
| Breaks ECDSA (quantum) | Needs a valid ML-DSA-44 signature as well; the account holds |
| Breaks ML-DSA-44 or exploits a verifier flaw | Needs the current one-time ECDSA key as well; the account holds |
| Steals the post-quantum vault key | Needs the owner's hardware wallet as well; the account holds |
| Observes a signed operation in transit | Cannot change `nextSigner` (it is signed); the exposed key is retired when the operation lands |
| Replays an old signature | Fails: the signer has rotated, and the unlock nonce has advanced |
| Steals the guardian key | Can lock the account; cannot move funds or unlock it |
| Holds both owner keys | Controls the account unless the guardian locks it first; once locked, any unlock waits out the delay and the guardian can cancel it |

### 5.2 Assumptions

- ML-DSA-44 provides NIST security category 2 against classical and quantum attackers.
- The on-chain verifier correctly implements FIPS 204 verification. It ships with known-answer tests, ACVP vectors and formal-methods artifacts; an independent audit is planned.
- Registered keys come from seed-bound registration (Section 3.4).
- The signing tool advances the derivation index on every operation and keeps indexes unique across accounts; the on-chain registry enforces uniqueness within each account.
- The exposure window for a one-time key is the time between signing and inclusion. On Arbitrum and Base, sequencers keep pending transactions private and produce blocks about every 250 ms to 2 s.

### 5.3 Review status

The code has passed one automated review; its three findings — retired-key reuse, immediate guardian replacement during unlock, and seed input through command-line arguments — are fixed and covered by tests. An independent audit covering the module and the ML-DSA verifier is being arranged through the Arbitrum Security Program.

## 6. Performance

| Measurement | Gas |
| --- | --- |
| `validateUserOp` (hybrid check, rotation, registry write) | ~1.24M |
| Kernel v3.3 operation, one transfer (measured on-chain, Arbitrum Sepolia) | 1,452,638 |
| Kernel v3.3 operation, one transfer (measured on-chain, Robinhood Chain testnet) | 1,450,668 |
| Safe + Safe7579 operation, one transfer (fork) | ~1.53M |
| Publishing one post-quantum key blob (once per key) | ~4.1M |

ML-DSA verification accounts for most of the cost. On rollups the L1 data fee for the 2.4 KB signature is a further, chain-dependent component. A Rust verifier under Arbitrum Stylus lowers verification cost by about an order of magnitude (about 110k gas reported by one open-source implementation), and the draft precompiles target 3,000–4,500 gas per verification.

## 7. Diamondz Quantum Shield product

The validator is the on-chain core of a wider product:

- **DQS Ring** — a wearable NFC key that authenticates the owner to the vault through a cryptographic challenge.
- **Access Gateway** — enforces the account's security level: ring; ring and biometric; ring, biometric and PIN; multiple devices; or a cold vault with delayed withdrawal.
- **Shield Vault** — holds the post-quantum signing key in protected hardware and signs only after the gateway approves.
- **Owner key** — the owner's hardware wallet signs with a fresh one-time key; both signatures are required on-chain.

The product is non-custodial by construction: the vault alone can never move funds.

## 8. Roadmap

| Stage | Milestone |
| --- | --- |
| Q4 2026 | Testnet deployment on Arbitrum Sepolia and Robinhood Chain (complete); third-party bundler integration |
| Q1 2027 | Independent audit of the module and verifier |
| After audit | Mainnet on Diamondz treasury Safes on Arbitrum One and Robinhood Chain |
| 2027 | ERC-7484 module registry listing; DQS Ring and Vault pilot; Stylus verifier |
| With Ethereum's migration | Native post-quantum precompiles as a drop-in verifier |

## References

1. NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (ML-DSA), 2024.
2. ERC-4337, *Account Abstraction Using Alt Mempool*; ERC-7562, *Account Abstraction Validation Scope Rules*.
3. ERC-7579, *Minimal Modular Smart Accounts*; ERC-7484, *Registry Extension for ERC-7579*.
4. EIP-712, *Typed Structured Data Hashing and Signing*.
5. Fireblocks Labs, *evm-ml-dsa-verifier* — https://github.com/fireblocks-labs/evm-ml-dsa-verifier
6. ZeroDev, *Kernel* — https://github.com/zerodevapp/kernel
7. Rhinestone, *Safe7579* — https://github.com/rhinestonewtf/safe7579
8. EIP-8051 (ML-DSA precompile) and EIP-8052 (Falcon precompile), drafts.
9. P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer," *SIAM Journal on Computing*, 1997.
