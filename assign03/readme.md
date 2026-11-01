# Assignment 3 — Keys, Addresses, and Signed Transactions

An educational **Ed25519** wallet for the toy network `course-testnet`. All
cryptography comes from maintained libraries: `ed25519-dalek` for signatures,
`getrandom` for OS randomness, and `sha2`, `ripemd` and `bs58` for hashing and encoding. No
elliptic-curve arithmetic or random-number generation is implemented here.

- Byte-level format: [`docs/transaction-format.md`](docs/transaction-format.md)
- Threat model: [`docs/threat-model.md`](docs/threat-model.md)

## Build and test

```bash
cargo test              # 17 tests
cargo build --release   # binary: ./target/release/wallet
```

## Walk-through

```bash
W=./target/release/wallet
$W keygen --name alice --dir keys      # writes keys/alice.privkey (0600, TEST-ONLY) + keys/alice.pub.json
$W keygen --name bob   --dir keys
$W address --key-file keys/bob.pub.json            # derive address
$W address --check TvkowRcnzANXud1jZHb9BDzaqSRa1jARiF   # validate + decode an address

$W sign --key keys/alice.privkey --to <bob-address> --amount 1250000 --nonce 7 \
        --memo "rent for october" --out signed.json
#   (or: $W sign --key keys/alice.privkey --tx unsigned_tx.json)

$W verify signed.json                                   # stateless check
$W verify signed.json --nonce-state seen.json --record  # accept + remember nonce
$W verify signed.json --nonce-state seen.json           # REJECTED: replayed nonce 7 …
$W bytes signed.json                                    # canonical signed bytes in hex
```

## Commands

| Command | Purpose |
|---|---|
| `keygen` | Creates a key from OS randomness. Prints and exports **only the public key**. The private key file has mode 0600 and a TEST-ONLY warning, and is never overwritten |
| `address` | Derives a Base58Check address (version `0x42` ‖ HASH160(pk) ‖ 4-byte checksum), or decodes and validates one with `--check` |
| `sign` | Builds or loads a transaction, refuses mainnet and keys that don't match the sender, then signs the canonical bytes |
| `verify` | Checks network, structure, address checksums, signer↔sender, signature canonicity, Ed25519 strict verification, and optionally the nonce |
| `bytes` | Prints the canonical signed bytes, for checking against the spec |

## Independent verification

[`examples/signed_tx.json`](examples/signed_tx.json) is a real signed
transaction. It contains only public data: the transaction, Alice's public key and the signature.
[`tools/independent_verify.py`](tools/independent_verify.py) is a separate
verifier written only from the spec, using Python's `cryptography` package:

```console
$ pip install cryptography
$ python3 tools/independent_verify.py examples/signed_tx.json
VALID (independent Python verifier)
signed bytes: 4354583100010e636f757273652d746573746e6574…
txid: 05344436bf8148b3f39f2f75fb4066d02e32859ed56fc88d1b467deb1ba8231d
```
Changing any field (for example `amount_units` 1250000 → 1250001) makes both the Rust
and Python verifiers print `REJECTED: bad signature`.

## Rejections (each one has a unit test in `src/tests.rs`)

| Case | Error |
|---|---|
| changed amount, nonce, memo or recipient | `signature does not verify for these transaction bytes` |
| wrong network (tx or verifier), or mainnet address on testnet | `wrong network …` / `address … does not belong to network …` |
| wrong signer (Mallory's key on Alice's transaction) | `wrong signer: sender is … but public key belongs to …` |
| replayed nonce (same or lower) | `replayed nonce 7 for … (last accepted nonce is 7)` |
| malformed address (bad Base58, wrong length, unknown version) | `malformed address …` / `unknown address version byte` |
| invalid checksum | `invalid address checksum` |
| non-canonical signature (S + L, uppercase hex, wrong length) | `non-canonical signature encoding` |
| unknown JSON field, negative or fractional amount, zero amount, version ≠ 1 | `malformed transaction …` |
| signing for `course-mainnet` | `this educational wallet refuses to operate on mainnet` |

Whitespace and key order: the signature covers the binary encoding in the spec,
not the JSON text. The test `whitespace_and_key_order_do_not_matter` checks that a compact
and a reordered, re-indented JSON produce identical signed bytes.

## Layout
```
src/lib.rs                      keys, addresses, canonical tx, sign/verify, nonce tracker
src/tests.rs                    unit tests
src/main.rs                     CLI
docs/                           byte format + threat model
tools/independent_verify.py     independent verifier (Python)
examples/                       public keys + a signed transaction (private keys are gitignored)
```

## Video demo
YouTube (unlisted): _add link here_
