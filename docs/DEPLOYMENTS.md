# Deployments

**Testnets only. UNAUDITED.** Same addresses on every chain (CREATE2, salt `keccak256("diamondz-quantum-shield/v1")`, no bytecode metadata). Deployed 2026-12-04 from `feat/dqs-validator` (after the Qodo review fixes).

## Shared contracts

| Contract | Address | Arbitrum Sepolia (421614) | Robinhood Chain testnet (46630) |
| --- | --- | --- | --- |
| Keccak-f[1600] helper | `0xfc2912073e2427ee346c42ae87943De0E088BB99` | yes | yes |
| MLDSA44Verifier | `0x89291D300fd137376920CCA2113F91e57c8A854d` | yes | yes |
| DQSValidator | `0xBBCb6DCf2c49Ee3c636efb0aC158Bc5598e18b4f` | yes | yes |

## Test key and account

| Item | Value |
| --- | --- |
| ML-DSA-44 key blob (testnet seed, registered with `--seed-file`) | `0x456d223ad68b5BC98DFa38B53052452Cd663e72F` |
| Blob code hash | `0x2c1f780f41326df08840da57cb3ccf336000524c5f656dc30e9d1dbeeed7e163` |
| Kernel v3.3 account (ZeroDev factory `0x2577507b78c2008Ff367261CB6285d44ba5eF2E9`) | `0x109B8008D098bBCb456F757011Dc3D41C9ec48E3` |

## Live user operations (`script/Smoke.s.sol`, self-bundled)

| Chain | handleOps transaction | Result | Op gas |
| --- | --- | --- | --- |
| Arbitrum Sepolia | `0x7a9c45dbe95f767d16495cd1cf8fd0467b50fa5b70f59621efa49e9e6b6c5c32` | success, signer rotated to `0x815bB7260f9361357C3146eB692b16152f7F182e` | 1,452,638 |
| Robinhood Chain testnet | `0x7ea1c0a45f07a76ef197ed739c5775605b980d8d58a73bc29ff4dcea9b71d6a1` | success, signer rotated to `0x815bB7260f9361357C3146eB692b16152f7F182e` | 1,450,668 |

Note for Arbitrum-stack chains: the L1 data fee (`gasUsedForL1`) is a large share of deploy gas and moves between estimate and inclusion. Use `--gas-estimate-multiplier 200`; the first Robinhood testnet attempt ran out of gas without it.
