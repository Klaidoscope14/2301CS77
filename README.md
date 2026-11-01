# 2301CS77 — Blockchain Assignments (IIT Patna, July–Dec 2026)

Assignments 1–6 are written in **Rust** (stable, tested with 1.99) and tested with `cargo test`.
Assignment 7 is **Solidity**, as the assignment requires, using the Rust-based **Foundry** toolchain.
Each folder is self-contained. It has its own `readme.md` with run instructions, and a dependency
manifest with a lock file (`Cargo.toml` + `Cargo.lock`, or `foundry.toml`).

| Folder | Assignment | Quick start |
|---|---|---|
| [`assign01`](assign01) | Bytes, hashes, reproducible data: `hashlab` CLI | `cargo test && cargo run --release -- text "Alice pays Bob 10"` |
| [`assign02`](assign02) | Merkle trees and inclusion proofs | `cargo test && cargo run --release -- bench` |
| [`assign03`](assign03) | Keys, addresses, signed transactions (Ed25519 wallet) | `cargo test && cargo run --release -- keygen --name alice` |
| [`assign04`](assign04) | UTXO ledger and transaction validator | `cargo test && cargo run --release -- demo` |
| [`assign05`](assign05) | Blocks, PoW, forks, reorganisation | `cargo test && cargo run --release -- report` |
| [`assign06`](assign06) | P2P mempool and block relay (5 nodes over TCP) | `cargo test && cargo run --release -- sim` |
| [`assign07`](assign07) | Solidity escrow: spec → tests → Anvil deployment | `./test.sh && ./run_local.sh` |

Later assignments build on earlier ones through Cargo path dependencies:
`assign04 → assign03`, `assign05 → assign04 + assign02`, `assign06 → assign05`.

## Prerequisites
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh     # Rust
curl -L https://foundry.paradigm.xyz | bash && foundryup             # Foundry (assignment 7)
```

## Run everything
```bash
for d in assign0{1..6}; do (cd $d && cargo test --release); done
(cd assign07 && ./test.sh)
```
