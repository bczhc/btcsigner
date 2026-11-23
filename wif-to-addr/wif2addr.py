#!/usr/bin/env python3
"""
wif2addr.py — derive Bitcoin addresses (P2WPKH / P2PKH) from a WIF private key.

Pure-math, self-contained implementation: secp256k1 scalar multiplication,
base58check, bech32, and hash160 are all written out here (no crypto library).
It is meant as an *independent* cross-check against `btcsigner wif2addr`, which
uses libsecp256k1 / rust-bitcoin. Two independent implementations agreeing on
the same WIF gives confidence that the WIF -> address derivation is correct.

Usage:
    python3 wif2addr.py <WIF> [<WIF> ...]

For each WIF it prints the decoded secret, the public key, and the P2WPKH and
P2PKH addresses + scriptPubKeys. The network (mainnet vs testnet) is read from
the WIF's version byte (0x80 = mainnet, 0xef = testnet).
"""

import hashlib
import sys

# --- secp256k1 curve parameters ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
A = 0  # curve is y^2 = x^3 + 7

# --- base58 alphabet ---
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# --- bech32 ---
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def ripemd160(b: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", b).digest()
    except (ValueError, TypeError):
        raise SystemExit(
            "RIPEMD160 is not available in this Python's hashlib "
            "(OpenSSL 3 legacy provider). Run `pip install ripemd` and retry."
        )


def hash160(b: bytes) -> bytes:
    """RIPEMD160(SHA256(b)), the HASH160 used in Bitcoin addresses."""
    return ripemd160(sha256(b))


# --- secp256k1 point arithmetic ---
def inv(x: int) -> int:
    return pow(x, -1, P)


def point_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % P == 0:  # P + (-P), or doubling a point whose y == 0
            return None
        # doubling (tangent); A == 0 for secp256k1
        lam = (3 * x1 * x1 + A) * inv(2 * y1) % P
    else:
        lam = (y2 - y1) * inv((x2 - x1) % P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, point=G):
    """k * point, double-and-add."""
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


# --- base58 / base58check ---
def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    body = b""
    while n:
        n, r = divmod(n, 256)
        body = bytes([r]) + body
    n_leading = len(s) - len(s.lstrip("1"))
    return b"\x00" * n_leading + body


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    n_leading = len(b) - len(b.lstrip(b"\x00"))
    return "1" * n_leading + out


def b58check_encode(version: int, payload: bytes) -> str:
    data = bytes([version]) + payload
    return b58encode(data + sha256(sha256(data))[:4])


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    data, checksum = raw[:-4], raw[-4:]
    if sha256(sha256(data))[:4] != checksum:
        raise ValueError("bad base58check checksum")
    return data


# --- bech32 (BIP173, for witness v0) ---
def bech32_polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= BECH32_GEN[i]
    return chk


def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_create_checksum(hrp, data):
    values = bech32_hrp_expand(hrp) + data
    pm = bech32_polymod(values + [0] * 6) ^ 1  # bech32 constant (v0)
    return [(pm >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp, data):
    checksum = bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(BECH32[d] for d in data + checksum)


def convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


# --- WIF decoding ---
def decode_wif(wif: str):
    data = b58check_decode(wif)
    version = data[0]
    if version == 0x80:
        network = "mainnet"
    elif version == 0xEF:
        network = "testnet"
    else:
        raise ValueError(f"unknown WIF version byte 0x{version:02x}")

    if len(data) == 33:
        secret = data[1:]
        compressed = False
    elif len(data) == 34 and data[-1] == 0x01:
        secret = data[1:-1]
        compressed = True
    else:
        raise ValueError(f"unexpected WIF payload length {len(data)}")
    return network, secret, compressed


def pubkey_from_secret(secret: bytes, compressed: bool) -> bytes:
    k = int.from_bytes(secret, "big")
    x, y = scalar_mult(k)
    if compressed:
        return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def p2wpkh(pubkey: bytes, hrp: str):
    h160 = hash160(pubkey)
    spk = bytes([0x00, 0x14]) + h160
    addr = bech32_encode(hrp, [0] + convertbits(h160, 8, 5))
    return addr, spk


def p2pkh(pubkey: bytes, version: int):
    h160 = hash160(pubkey)
    spk = bytes([0x76, 0xA9, 0x14]) + h160 + bytes([0x88, 0xAC])
    addr = b58check_encode(version, h160)
    return addr, spk


def main():
    wifs = sys.argv[1:]
    if not wifs:
        print(__doc__)
        sys.exit(2)

    for i, wif in enumerate(wifs):
        if i:
            print()
        network, secret, compressed = decode_wif(wif)
        pubkey = pubkey_from_secret(secret, compressed)

        hrp = "bc" if network == "mainnet" else "tb"
        pkh_version = 0x00 if network == "mainnet" else 0x6F

        print(f"#{i}  network={network}  compressed={str(compressed).lower()}")
        print(f"    secret:  {secret.hex()}")
        print(f"    pubkey:  {pubkey.hex()}")
        if compressed:
            addr, spk = p2wpkh(pubkey, hrp)
            print(f"    P2WPKH:  {addr}")
            print(f"    P2WPKH spk: {spk.hex()}")
        else:
            print("    P2WPKH:  (unavailable — key is uncompressed)")
        addr, spk = p2pkh(pubkey, pkh_version)
        print(f"    P2PKH:   {addr}")
        print(f"    P2PKH spk:  {spk.hex()}")


if __name__ == "__main__":
    main()
