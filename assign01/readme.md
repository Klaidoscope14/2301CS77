# Assignment 1 — `hashlab`: Bytes, Hashes, and Reproducible Data

Rust command-line tool for SHA-256 diagnostics. SHA-256 comes from the
RustCrypto `sha2` crate. This project only implements handling the bytes
correctly around it.

## Build, test, run

Requires Rust stable (tested with 1.99). All dependencies are pinned in `Cargo.lock`.

```bash
cargo test                      # unit + CLI integration tests
cargo build --release
./target/release/hashlab --help
```

(`cargo run --release -- <args>` works too.)

## Commands

| Command | What it does |
|---|---|
| `hashlab text "<s>"` | Hashes the UTF-8 bytes of the argument, adding no newline |
| `hashlab hex <hex>` | Hashes raw bytes. Takes an optional `0x` prefix. Odd length, whitespace and non-hex characters are rejected |
| `hashlab file <path>` | Streams the file in 64 KiB chunks. `-` reads stdin |
| `hashlab avalanche --text/--hex/--file <x> --bit N` | Flips one input bit and prints the Hamming distance between the two digests |
| `hashlab canonical-json [--show] <path>` | Canonicalises a JSON object, then hashes it |
| `hashlab lookalikes` | Shows visually similar inputs that have different bytes |

`text`, `hex`, `file` and `canonical-json` print:

```
bytes: <length in bytes>
sha256: <64 hex chars>
sha256_base64: <44 base64 chars>
```

```console
$ hashlab text "Alice pays Bob 10"
bytes: 17
sha256: 69ad18dfd1ac4b3d711b02ee62caa00a82f0f67cc11ebacdd0c0ede0d8b6eaed
sha256_base64: aa0Y39GsSz1xGwLuYsqgCoLw9nzBHrrN0MDt4Ni26u0=

$ echo "Alice pays Bob 10" | hashlab file -      # echo appends "\n"
bytes: 18
...

$ hashlab avalanche --text "Alice pays Bob 10" --bit 7
input_bytes: 17
flipped_bit: 7 (byte 0, mask 0x01)
sha256_original: 69ad18df...
sha256_flipped:  effa3a72...
changed_bits_in_digest: 119
```

The assignment example shows `bytes: 18` for `"Alice pays Bob 10"`. The
string itself is 17 bytes. 18 is what you get when a trailing newline is
included (as with `echo`), and the tool reports both cases accurately.

### Bit numbering (`avalanche`)
Bit `0` is the most significant bit of byte 0, and bit `7` is its least
significant bit. Bit `8` is the MSB of byte 1, and so on. An index ≥ 8 × length
is rejected.

## Canonical JSON rules (`canonical-json`)

1. The top-level value must be an **object**.
2. **Duplicate keys** at any depth are rejected.
3. Object keys are **sorted by Unicode code point** (the same as UTF-8 byte
   order), recursively. Array order is preserved.
4. There is **no insignificant whitespace**: no spaces, indentation or trailing newline.
5. **Numbers must be integers** (any size that fits i64/u64), written in decimal
   without a `+`, leading zeros, a fraction or an exponent. `1.5`, `1.0` and `1e3` are
   rejected, because float formatting differs between languages.
6. **Strings** keep their exact characters (no Unicode normalisation). Only
   `"` and `\` are escaped, plus control characters: `\b \f \n \r \t` use
   their short forms and other characters below U+0020 use `\u00XX` in lowercase hex. All other
   characters, non-ASCII included, are emitted as raw UTF-8.
7. `true`, `false` and `null` are written as literals.
8. The hash is SHA-256 of the UTF-8 bytes of the result.

Strings are deliberately *not* NFC-normalised. Changing what a user signed is
the job of the input layer, not the serializer. `hashlab lookalikes` shows why
this matters.

## Lookalike demonstration

`hashlab lookalikes` prints bytes and hashes for these pairs:
- `"Alice pays Bob 10"` versus the same string with `\n`, plus LF versus CRLF
- `café` in NFC (`63 61 66 c3 a9`) versus NFD (`63 61 66 65 cc 81`)
- `{"amount":10}` versus `{"amount":"10"}`
- the same object with its keys in a different order (canonical-json makes those two equal)

## Acceptance checks and how to reproduce them

| Check | How |
|---|---|
| Matches an independent SHA-256 utility | `hashlab file X` vs `shasum -a 256 X` (also automated in `tests/cli.rs`) |
| Rejects malformed hex | `hashlab hex abc` → `error: malformed hex: odd number of digits (3)`, exit code 2 |
| Distinguishes a trailing newline | `hashlab text "a"` vs `printf 'a\n' \| hashlab file -` |
| 100 MB file without about 100 MB of memory | see below |

```bash
dd if=/dev/urandom of=big.bin bs=1m count=100
/usr/bin/time -l ./target/release/hashlab file big.bin   # macOS (Linux: /usr/bin/time -v)
```

Measured on an Apple Silicon Mac: **maximum resident set size about 2 MB** for a
104,857,600-byte file, and the digest matched `shasum -a 256`.

## Layout

```
src/lib.rs    hashing, hex parsing, bit flip, canonical JSON, lookalikes (+ unit tests)
src/main.rs   CLI (clap)
tests/cli.rs  end-to-end tests of the binary
```

## Video demo

YouTube (unlisted): _add link here_
