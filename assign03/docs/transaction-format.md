# course-testnet transaction format (v1)

This is the normative specification. A verifier written only from this page (for example
[`tools/independent_verify.py`](../tools/independent_verify.py)) must accept
exactly the transactions the Rust wallet accepts.

## 1. Primitives

| Name | Definition |
|---|---|
| `SHA256(x)` | FIPS 180-4 |
| `SHA256d(x)` | `SHA256(SHA256(x))` |
| `HASH160(x)` | `RIPEMD160(SHA256(x))` |
| Signature | Ed25519 (RFC 8032), pure mode with no prehash or context |
| Integers | unsigned, **big-endian**, fixed width |

## 2. Keys

- The secret key is a 32-byte Ed25519 seed taken from the OS CSPRNG (`getrandom`).
- The public key is the 32-byte compressed Edwards point, written in JSON as 64 lowercase hex characters.

## 3. Address

```
payload  = version_byte (1) ‖ HASH160(public_key) (20)       -- 21 bytes
checksum = SHA256d(payload)[0..4]                             -- 4 bytes
address  = Base58(payload ‖ checksum)                         -- Bitcoin alphabet
```

| Network | `network_id` | version byte | Address prefix |
|---|---|---|---|
| test network | `course-testnet` | `0x42` | `T` or `U` |
| main network (never used by this wallet) | `course-mainnet` | `0x00` | `1` |

A decoder MUST reject: characters outside the Base58 alphabet, a decoded length other
than 25 bytes, a checksum mismatch, and an unknown version byte.

## 4. Transaction JSON

```json
{
  "version": 1,
  "network_id": "course-testnet",
  "sender": "<address>",
  "recipient": "<address>",
  "amount_units": 1250000,
  "nonce": 7,
  "memo_hash": "<64 lowercase hex>"
}
```

- Exactly these 7 keys must be present. Unknown keys are rejected.
- Key order and whitespace carry no meaning, because only the bytes in §5 are signed.
- `version` is a u16 and must equal 1.
- `network_id` has 1–32 characters from `[a-z0-9-]`.
- `amount_units` is a u64 in the smallest unit and must be greater than 0. Negative numbers, fractions and exponents are rejected.
- `nonce` is a u64.
- `memo_hash` is the SHA-256 of the memo text. The memo itself is never signed or published.
- The version bytes of `sender` and `recipient` must match `network_id`.

## 5. Canonical signed bytes

| Offset | Size | Field | Encoding |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `CTX1` (`43 54 58 31`) — domain separation |
| 4 | 2 | version | u16 BE |
| 6 | 1 | `n` = len(network_id) | u8 |
| 7 | n | network_id | ASCII |
| 7+n | 21 | sender | address payload (version byte ‖ HASH160) |
| 28+n | 21 | recipient | address payload |
| 49+n | 8 | amount_units | u64 BE |
| 57+n | 8 | nonce | u64 BE |
| 65+n | 32 | memo_hash | raw bytes |

The total is `97 + n` bytes, which is 111 for `course-testnet` (n = 14). Every field has a fixed width or a
length prefix, so the encoding is injective: two different transactions cannot
produce the same bytes.

`txid = SHA256(signed bytes)`.

### Worked example ([`examples/signed_tx.json`](../examples/signed_tx.json))

```
43545831                                   magic "CTX1"
0001                                       version 1
0e                                         len 14
636f757273652d746573746e6574               "course-testnet"
42 438c30fae74b667af6bd5675923f02bebf6b7b1f   sender  (0x42 ‖ hash160)
42 eb456ac0525ed4a760f5adff288412ad2251cb5f   recipient
00000000001312d0                           amount 1,250,000 = 0x1312d0
0000000000000007                           nonce 7
2f82e5041bac1ac4fc5145452755b248d3259e4c17b8fa2c54b86fe6931963ba   SHA256("rent for october")
```
`txid = 05344436bf8148b3f39f2f75fb4066d02e32859ed56fc88d1b467deb1ba8231d`

## 6. Signed envelope

```json
{ "tx": { …§4… }, "public_key": "<64 hex>", "signature": "<128 hex>" }
```
`signature = Ed25519.sign(secret_key, signed_bytes)`, which is `R (32 bytes) ‖ S (32 bytes, little-endian)`.

## 7. Verification rules, in order

1. `tx.network_id` equals the verifier's network → otherwise **wrong network**
2. The §4 rules hold → otherwise **malformed transaction / address / checksum**
3. `HASH160(public_key)` equals the sender's hash, with the same version byte → otherwise **wrong signer**
4. The signature is exactly 128 lowercase hex characters and `S < L` (with L = 2²⁵² + 27742317777372353535851937790883648493) → otherwise **non-canonical signature**
5. Ed25519 *strict* verification over the §5 bytes (this also rejects small-order and non-canonical `R`/`A`) → otherwise **bad signature**
6. A stateful verifier also requires `nonce > last accepted nonce for this sender` → otherwise **replayed nonce**
