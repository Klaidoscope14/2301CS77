# Assignment 2 — Merkle Trees and Proofs of Inclusion

A Merkle-tree library (`src/lib.rs`) and CLI (`merkle`) written from scratch.
SHA-256 comes from the RustCrypto `sha2` crate, and no Merkle-tree package is used.

## Build, test, run

```bash
cargo test                       # unit tests + committed test vectors + CLI round-trip
cargo build --release
./target/release/merkle root  examples/five_tx.txt
./target/release/merkle prove examples/five_tx.txt --index 2 --out proof.json
./target/release/merkle verify --leaf tx2 --proof proof.json \
    --root 410e561afb28190ea4a953dc541c5ee3965b9abc09724adfe1467fd55dfc1949
./target/release/merkle tree  examples/five_tx.txt   # every level, for diagrams
./target/release/merkle bench                        # 8, 1024, 100000, 1000000 leaves
```

The leaves file holds one leaf per line, and each leaf is the line's UTF-8 bytes without the `\n`. A
final newline does not add a leaf. Add `--hex` to read each line as hex bytes, or
pass `-` to read from stdin.

## Specification

| Item | Rule |
|---|---|
| Hash `H` | SHA-256 |
| Leaf hash | `H(0x00 ‖ data)` |
| Internal node | `H(0x01 ‖ left ‖ right)` |
| Empty tree (0 leaves) | `H("")` = `e3b0c442…b855` |
| One leaf | root = leaf hash |
| Odd node count at a level | The last node has no partner and is **promoted unchanged** to the next level. It is **never duplicated** |
| Hash encoding in JSON | exactly 64 **lowercase** hex characters |

The promotion rule produces exactly the RFC 6962 Merkle Tree Hash (split at
the largest power of two smaller than *n*). The test
`matches_rfc6962_definition` checks this for 0–69 leaves. Avoiding
duplication removes Bitcoin's CVE-2012-2459 ambiguity, where `[a,b,c]` and `[a,b,c,c]`
have the same root. The `0x00`/`0x01` prefixes stop an internal node from being passed off
as a leaf (a second-preimage attack). Both properties are tested.

### Proof directions
`side` gives the position of the **sibling** relative to the running hash:
- `"left"`: `acc = H(0x01 ‖ sibling ‖ acc)`
- `"right"`: `acc = H(0x01 ‖ acc ‖ sibling)`

Siblings are listed from leaf level up to the root. A level where the node is
promoted contributes **no** entry.

### Proof JSON and validation
```json
{ "leaf_index": 2, "tree_size": 5,
  "siblings": [ {"side":"right","hash":"…"}, {"side":"left","hash":"…"}, {"side":"right","hash":"…"} ] }
```
`leaf_index` and `tree_size` fully determine the proof's shape. The verifier
recomputes the required shape *before* hashing anything (`expected_path`) and rejects:
- malformed JSON, unknown fields, or negative or non-integer numbers
- malformed hashes: wrong length, uppercase, or non-hex characters
- a `side` other than `left`/`right`, or the wrong side for that position
- `leaf_index ≥ tree_size`, or `tree_size = 0`
- proofs that are too long or too short, or that hash to a different root (wrong leaf, wrong index, tampered sibling)

**A limitation worth knowing.** The root commits to the leaves, but on its own
it does not commit to `tree_size`. For example, index 2 has the same proof shape in 5- and 6-leaf trees. This
is the same in Certificate Transparency, where the size comes from a signed tree
head. If the size is known, pass it: `merkle verify … --tree-size 5` (or
`verify_sized` in the library), and a mismatched size is rejected.

## Diagram: proof path for five transactions (leaf `tx2`)

Generated with `merkle tree examples/five_tx.txt`. Hashes are truncated to 8 hex characters.

```mermaid
graph TD
    R["root 410e561a"]
    N20["N2,0 f7ef01f2"]
    N10["N1,0 e7f5de3c<br/>SIBLING #2 (left)"]
    N11["N1,1 fb92ff71"]
    L0["L0 tx0 a91327b9"]
    L1["L1 tx1 b535c0e4"]
    L2["L2 tx2 8f968b0e<br/>PROVEN LEAF"]
    L3["L3 tx3 dd92b235<br/>SIBLING #1 (right)"]
    L4["L4 tx4 590b66ca<br/>SIBLING #3 (right)<br/>promoted twice"]
    R --> N20
    R --> L4
    N20 --> N10
    N20 --> N11
    N10 --> L0
    N10 --> L1
    N11 --> L2
    N11 --> L3
    style L2 fill:#2e7d32,color:#fff
    style N11 fill:#a5d6a7
    style N20 fill:#a5d6a7
    style R fill:#a5d6a7
    style L3 fill:#ffb74d
    style N10 fill:#ffb74d
    style L4 fill:#ffb74d
```

```
                         root 410e561a  = H(01 ‖ f7ef01f2 ‖ 590b66ca)
                        /              \
              f7ef01f2                  590b66ca  ← sibling 3 (right), promoted from level 0
             /         \
     [e7f5de3c]         fb92ff71  = H(01 ‖ 8f968b0e ‖ dd92b235)
  ↑ sibling 2 (left)   /        \
     /      \     *8f968b0e*   [dd92b235] ← sibling 1 (right)
  tx0       tx1      tx2          tx3          tx4
```

The full proof is in [`examples/proof_tx2.json`](examples/proof_tx2.json). Leaf
`tx4` has a single-step proof (`left: f7ef01f2`) because it is promoted at levels 0 and 1.

## Test vectors

[`test-vectors/vectors.json`](test-vectors/vectors.json) contains the root and every
proof for trees of 0, 1, 2, 3, 4, 5, 7, 8 and 9 leaves (`tx0`, `tx1`, …).
`merkle vectors` regenerates the file, and `tests/vectors.rs` checks it.

## Performance report

`cargo build --release && ./target/release/merkle bench`, run on an Apple Silicon Mac. Leaves are
`tx-00000000` … (11 bytes each). Each proof is for the middle leaf, and verify time is the
mean of 1000 runs.

| leaves | build time | proof siblings | proof bytes (binary) | proof JSON bytes | verify time |
|---:|---:|---:|---:|---:|---:|
| 8 | 3.0 µs | 3 | 115 | 409 | 0.25 µs |
| 1,024 | 85 µs | 10 | 346 | 1,233 | 0.78 µs |
| 100,000 | 8.4 ms | 17 | 577 | 2,051 | 1.3 µs |
| 1,000,000 | 86 ms | 20 | 676 | 2,403 | 1.5 µs |

The binary size assumes 16 bytes for index and size plus 33 bytes per step (a side byte and a hash).

Construction is O(n): it takes 2n−1 hash calls and stays roughly linear, at about 85 ns per leaf.
Proof size and verification time are O(log n), so a million transactions
need just 20 sibling hashes, about 0.6 KB in binary.

## Layout
```
src/lib.rs                hashing, tree, prove/verify, strict JSON (+ unit tests)
src/main.rs               CLI: root, prove, verify, tree, bench, vectors
tests/vectors.rs          vector + CLI tests
test-vectors/vectors.json committed vectors
examples/                 five-transaction example and proof
```

## Video demo
YouTube (unlisted): _add link here_
