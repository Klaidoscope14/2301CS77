# Assignment 4 — A UTXO Ledger and Transaction Validator

An in-memory, Bitcoin-style UTXO ledger with pay-to-public-key-hash (P2PKH) locks,
a validator with all-or-nothing state updates, a wallet-side builder with
deterministic coin selection, and snapshot persistence. Keys, HASH160 and
Ed25519 signing are reused from [Assignment 3](../assign03) through a path dependency.

## Build, test, run

```bash
cargo test                            # 26 tests (tests/ledger.rs)
cargo build --release
./target/release/utxo demo --out examples   # regenerates trace.md and the snapshots
```

Interactive use. Keys are deterministic, **test-only** keys derived from a label:
```bash
U=./target/release/utxo
$U init  --snapshot s.json --fund alice:40 --fund alice:70
$U pay   --snapshot s.json --from alice --to bob --amount 85 --fee 2 --out tx.json
$U apply --snapshot s.json tx.json      # ACCEPTED … fee=2
$U apply --snapshot s.json tx.json      # REJECTED: transaction … was already applied
$U show  s.json
```

## Data model (`src/tx.rs`)

| Item | Definition |
|---|---|
| OutPoint | `transaction_id (32 B) + output_index (u32)`, written `txid:vout` |
| Output | `value: u64` (integer units, ≤ `MAX_MONEY` = 2.1 × 10¹⁵) + `lock` |
| Lock | `P2PKH { pubkey_hash }`, where pubkey_hash = RIPEMD160(SHA256(Ed25519 pubkey)) |
| Input | `prevout` + witness `{ pubkey (32 B), signature (64 B) }` |
| Transaction | `version (u32) · inputs · outputs · lock_time (u64)` |

**Canonical bytes** (all integers big-endian):
```
u32 version | u32 n_in  | n_in  × ( 32B prev_txid | u32 vout )
            | u32 n_out | n_out × ( u64 value | u8 lock_type=0x01 | 20B pubkey_hash )
            | u64 lock_time
```
- **txid** = SHA256d(canonical bytes). Witnesses are excluded, as with SegWit, so that changing a signature's
  encoding cannot change the ID.
- **sighash** for input *i* = `SHA256("UTXO-SIGHASH-V1" ‖ canonical bytes ‖ u32 i ‖ spent value ‖ spent lock)`.
  Each signature therefore commits to every input and output, and to the value being spent.

## Validation rules (`Ledger::check`), in order

1. `version == 1`, at least one input (only coinbase can create coins), at least one output
2. The txid has not already been applied, so a replayed signed transaction is rejected
3. Every output value is greater than 0 and at most `MAX_MONEY`, and the output sum is computed with `checked_add` and capped at `MAX_MONEY`
4. Every input refers to a distinct outpoint (no duplicate inputs)
5. Every referenced output exists. If it was spent earlier, the error names the transaction that spent it
6. The input sum is computed with `checked_add` and capped at `MAX_MONEY`
7. P2PKH: `HASH160(witness.pubkey) == lock.pubkey_hash`, and Ed25519 **strict** verification of the sighash passes
8. `Σinputs ≥ Σoutputs`. The fee is the difference
9. **Policy:** `fee ≤ max_fee` (default 10,000). A change output that is missing or too small would otherwise
   silently hand value to miners. Change that is too *large* is caught by rule 8

**Atomicity.** `check` is a pure function of `&self`. `apply` runs `check` first,
then `commit`, which cannot fail. A rejected transaction therefore changes nothing, and every
rejection test asserts that the ledger equals its previous clone. `undo` reverses
an applied transaction, and Assignment 5 uses it for reorganisations.

## Coin selection (`src/builder.rs`)

**Largest-first.** Candidates are sorted by value descending, with ties broken by outpoint ascending, and taken until
`amount + fee` is covered. Change (`total − amount − fee`) goes back to the payer as
output 1, or is omitted when it is zero. The result is deterministic: identical inputs always give identical
transactions (test `t03`).

Scenario: Alice holds 40 and 70 and pays Bob 85 with a fee of 2. Selection takes 70, then 40,
giving outputs Bob 85 and Alice change 23. Fee = 110 − 108 = 2.

## Persistence

`Ledger::save` writes a JSON snapshot. It writes to a temp file and then renames it, so a crash
can't leave a partial file. The snapshot contains the sorted UTXO set, the spent-by index,
the applied txids, and a **UTXO commitment** (SHA-256 over the sorted entries). `load`
recomputes the commitment and refuses a snapshot whose contents don't match it (test `t25`).
Reloading gives a ledger equal to the original (test `t24`).

## Deliverables in this folder

| Deliverable | Where |
|---|---|
| Validator | `src/ledger.rs` |
| Wallet-side builder | `src/builder.rs` |
| 26 tests | `tests/ledger.rs` |
| Sample ledger snapshots | `examples/snapshot_0_genesis.json`, `snapshot_1_after_payment.json`, `snapshot_final.json` |
| Accepted and rejected trace with reasons | [`examples/trace.md`](examples/trace.md) |
| Sample signed transaction | `examples/tx_alice_pays_bob.json` |

### Test ↔ acceptance-check map

| Acceptance check | Tests |
|---|---|
| nonexistent inputs | t08, t09 |
| repeated outpoints within one tx | t10 |
| second spend of a consumed output | t11, and t02 (the same tx replayed) |
| bad signatures | t12, t13 (wrong key), t14 (tampered output) |
| negative or overflowing values | t19, t20 |
| excessive creation of value | t15 |
| incorrect change | t16 (too large), t17 (missing) |
| failure leaves state unchanged | every rejection test, plus t22 (fails at input 1 after input 0 passed) |
| persist and reload | t24, t25 |

## Video demo
YouTube (unlisted): _add link here_
