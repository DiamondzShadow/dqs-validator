# Diamondz Quantum Shield — Litepaper

*December 2026 · Status: live on testnets, audit in preparation*

## The problem

Every Ethereum and Arbitrum account is protected by ECDSA. A large enough quantum computer running Shor's algorithm can recover an ECDSA private key from its public key. An address is a hash of the public key, so a key that has never signed is safe while it sits there. The moment a key signs anything — a transaction, a permit, a multisig approval — its public key becomes recoverable from the signature, and it stays exposed for as long as that key controls funds.

Ethereum's post-quantum signature precompiles are still drafts with no scheduled upgrade. The accounts that matter most — treasuries, multisigs, long-lived admin keys — need protection that works on today's chains.

## The solution

**Diamondz Quantum Shield (DQS)** is a validator module for smart accounts (ERC-7579). It works on Arbitrum, Robinhood Chain and any EVM chain today, with no protocol change.

Every operation requires **two signatures over the same message**:

1. **A post-quantum signature** — ML-DSA-44, the NIST standard FIPS 204 — verified on-chain.
2. **An ECDSA signature from a one-time key** — a hardware-wallet address that has never signed before.

Inside the same operation, DQS retires the ECDSA key that just signed and installs the next never-used one. An exposed public key never controls the account again, and retired keys are recorded so they can never return.

## What it adds

| Feature | What it does |
| --- | --- |
| Hybrid signing | An attacker must defeat both ML-DSA-44 and the current one-time ECDSA key, whether they use a classical or a quantum computer |
| One-time keys | Each ECDSA key signs once and is retired in the same transaction |
| Quantum Lockdown | A guardian freezes the account instantly; unlocking takes a fresh two-key signature and a waiting period the guardian can cancel |
| Safe key onboarding | Post-quantum keys are re-derived from their seed before use, blocking forgeable "degenerate" keys |
| Works with existing wallets | Runs as a module on ZeroDev Kernel and on Safe (via Safe7579) |

## Status

- **Live on Arbitrum Sepolia and Robinhood Chain testnet** at the same address on both: `0xBBCb6DCf2c49Ee3c636efb0aC158Bc5598e18b4f`.
- Real two-signature transactions have executed on both chains (about 1.45M gas each).
- 38 automated tests, including end-to-end runs on ZeroDev Kernel v3.3 and Safe v1.4.1.
- Reviewed once by automated code review; all three findings fixed.
- **Not yet audited.** An audit is being arranged through the Arbitrum Security Program before any mainnet funds depend on it.

## Roadmap

1. **Audit** of the module and the ML-DSA verifier it relies on (Q1 2027).
2. **Mainnet** on Diamondz treasury Safes on Arbitrum One and Robinhood Chain.
3. **Third-party bundlers** — ZeroDev and others — for everyday use.
4. **DQS Ring and Vault** — a wearable key that unlocks the post-quantum vault, with security levels from a single tap to a delayed cold vault.
5. **Lower cost** — a Stylus (Rust) verifier on Arbitrum, and native precompiles when Ethereum adopts them.
6. **Open module registry listing**, so any ERC-7579 wallet can install DQS.

## Learn more

- Whitepaper: [`docs/WHITEPAPER.md`](WHITEPAPER.md)
- Code and tests: this repository (MIT)
- Deployments: [`docs/DEPLOYMENTS.md`](DEPLOYMENTS.md)
