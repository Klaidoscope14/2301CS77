# Assignment 7 — Solidity Escrow from Specification to Deployment

A buyer / seller / arbiter escrow in **Solidity 0.8.30**. It uses custom errors, events,
checks-effects-interactions, pull payments, and OpenZeppelin's `ReentrancyGuard`. It is built with
**Foundry** (forge, anvil, cast), the Rust-based Ethereum toolchain. Dependencies (`forge-std 1.9.7`,
`@openzeppelin-contracts 5.4.0`) are pinned in `foundry.toml` and fetched by Soldeer.

## Run

Requires Foundry (`curl -L https://foundry.paradigm.xyz | bash && foundryup`) and python3.

```bash
./test.sh          # ONE command from a clean checkout: installs deps, runs all 33 tests + gas report
./run_local.sh     # starts Anvil, deploys, interacts via script, verifies receipts/events/balances
```

(`forge test` on its own works once the dependencies are installed.)

## Deliverables

| Deliverable | File |
|---|---|
| Specification (written first) | [`docs/spec.md`](docs/spec.md) |
| Contract | [`src/Escrow.sol`](src/Escrow.sol) |
| Unit and fuzz tests | [`test/Escrow.t.sol`](test/Escrow.t.sol): 29 unit tests, 3 fuzz tests × 1000 runs |
| Invariant (stateful fuzz) tests | [`test/EscrowInvariant.t.sol`](test/EscrowInvariant.t.sol): 256 runs × 64 calls |
| Deployment and interaction script | [`script/Escrow.s.sol`](script/Escrow.s.sol) + [`run_local.sh`](run_local.sh) |
| State-machine diagram | [`docs/state-machine.md`](docs/state-machine.md) |
| Local transaction receipts | [`receipts/`](receipts/): `receipt-1..9.json`, `broadcast-run.json`, [`report.md`](receipts/report.md) |
| Gas report | [`docs/gas-report.txt`](docs/gas-report.txt) |
| Threat model | [`docs/threat-model.md`](docs/threat-model.md) |

## State machine

| State | Permitted transitions |
|---|---|
| Created | → Funded (`fund`, buyer, exact price) · → Cancelled (`approveCancel` by buyer **and** seller) |
| Funded | → Released (`release`, buyer) · → Disputed (`raiseDispute`, buyer or seller) |
| Disputed | → ResolvedToBuyer / ResolvedToSeller (`resolve`, arbiter) · → ResolvedToBuyer (`recoverAfterTimeout` after the window, stretch goal) |
| Terminal states | no further state-changing transition, only `withdraw()` of existing credit |

## What the tests prove

- **Every transition** has a success test that checks the emitted events, and **every rejected transition** has a revert test
  that checks the exact custom error. The wrong caller gets `Unauthorized`, the wrong state gets `InvalidState`, and so on.
  All 7 transitions are rejected in all 5 terminal states.
- **Balance equals liabilities** after every tested action (`_checkBooks()`). The invariant suite also checks this across
  16,384 random calls from random roles.
- **Unauthorized users cannot redirect funds:** caller roles are fuzzed, and an invariant checks that the arbiter and outsiders are never credited.
- **Terminal states cannot pay twice:** a second `withdraw` reverts, and an invariant checks that total paid ≤ price.
- **Reentrancy:** a malicious seller re-enters `withdraw` from `receive` and is paid exactly once.
- **Deposited amounts** are fuzzed (`uint96` price × `uint96` sent), and only the exact price is ever accepted.

## Local deployment (Anvil, chain 31337)

`run_local.sh` broadcasts 9 real transactions from Anvil's buyer, seller and arbiter test accounts.
Deal 1 runs fund → release → withdraw. Deal 2 runs fund → dispute → resolve(buyer) → withdraw. The script then uses `cast` to verify
every receipt's status, gas and event topics, the deployed bytecode (4,203 bytes) and code hash, the final state,
and that the contract balance and liabilities are both 0. From [`receipts/report.md`](receipts/report.md):

| function | gas used | events |
|---|---:|---|
| deploy | 986,263 | |
| `fund()` | 46,781 | StateChanged, Funded |
| `release()` | 74,275 | StateChanged, Released |
| `raiseDispute()` | 51,904 | StateChanged, DisputeRaised |
| `resolve(bool)` | 74,787 | StateChanged, Resolved |
| `withdraw()` | 36,093 | Withdrawn |

Deployed addresses: `0x5FbDB2315678afecb367f032d93F642f64180aa3` (release path) and
`0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512` (dispute path). These are deterministic on a fresh Anvil node.

## Design notes

- **Pull payments:** transitions only credit balances, and ETH leaves only through `withdraw()`. This
  follows checks-effects-interactions with a checked low-level call. A payee that refuses ETH can't block the escrow.
- The contract avoids `tx.origin`, unbounded loops, timestamp equality (recovery uses `>=` with a window of at least 1 hour), and
  unchecked low-level calls.
- OpenZeppelin is used only for `ReentrancyGuard`. Everything essential to this escrow is in `Escrow.sol`.
- **Stretch goal:** the time-bounded recovery path. Its trust and replay assumptions are in spec §6 and the threat model.

## Video demo
YouTube (unlisted): _add link here_
