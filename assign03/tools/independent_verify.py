#!/usr/bin/env python3
"""Independent verifier for course-testnet signed transactions.

Written only from docs/transaction-format.md and shares no code with the Rust
wallet. Requires: Python 3.11+, `pip install cryptography`, and a hashlib
build with RIPEMD-160 (OpenSSL "legacy" provider, the default on macOS).

usage: python3 tools/independent_verify.py examples/signed_tx.json
"""
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
NETWORK = "course-testnet"
VERSION_BYTE = 0x42
L = 2**252 + 27742317777372353535851937790883648493


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def decode_address(s: str) -> bytes:
    raw = b58decode(s)
    if len(raw) != 25:
        raise ValueError(f"address {s}: {len(raw)} bytes, need 25")
    payload, check = raw[:21], raw[21:]
    if sha256(sha256(payload))[:4] != check:
        raise ValueError(f"address {s}: bad checksum")
    if payload[0] != VERSION_BYTE:
        raise ValueError(f"address {s}: version byte {payload[0]:#04x} is not testnet")
    return payload


def signing_bytes(tx: dict) -> bytes:
    assert set(tx) == {"version", "network_id", "sender", "recipient", "amount_units", "nonce", "memo_hash"}
    net = tx["network_id"].encode("ascii")
    memo = bytes.fromhex(tx["memo_hash"])
    assert len(memo) == 32 and tx["amount_units"] > 0
    return (
        b"CTX1"
        + tx["version"].to_bytes(2, "big")
        + bytes([len(net)]) + net
        + decode_address(tx["sender"])
        + decode_address(tx["recipient"])
        + tx["amount_units"].to_bytes(8, "big")
        + tx["nonce"].to_bytes(8, "big")
        + memo
    )


def main(path: str) -> int:
    env = json.load(open(path))
    tx = env["tx"]
    if tx["network_id"] != NETWORK or tx["version"] != 1:
        print("REJECTED: wrong network or version")
        return 1
    msg = signing_bytes(tx)
    pk = bytes.fromhex(env["public_key"])
    sig = bytes.fromhex(env["signature"])
    if env["signature"] != env["signature"].lower() or len(sig) != 64:
        print("REJECTED: non-canonical signature encoding")
        return 1
    if int.from_bytes(sig[32:], "little") >= L:
        print("REJECTED: non-canonical signature (S >= L)")
        return 1
    pkh = hashlib.new("ripemd160", sha256(pk)).digest()
    if decode_address(tx["sender"])[1:] != pkh:
        print("REJECTED: public key does not match sender address")
        return 1
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
    except InvalidSignature:
        print("REJECTED: bad signature")
        return 1
    print("VALID (independent Python verifier)")
    print("signed bytes:", msg.hex())
    print("txid:", sha256(msg).hex())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
