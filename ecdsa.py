"""ECDSA from scratch (educational: NOT constant time)."""
import hashlib, hmac
from dataclasses import dataclass

@dataclass(frozen=True)
class Curve:          # y^2 = x^3 + ax + b mod p, base point G of prime order n
    p: int; a: int; b: int; G: tuple; n: int

SECP256K1 = Curve(
    2**256 - 2**32 - 977, 0, 7,
    (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141)

P256 = Curve(   # used only for the official RFC 6979 test vector
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF, -3,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)

def add(c, P, Q):
    """Group law. None is the point at infinity."""
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0] and (P[1] + Q[1]) % c.p == 0: return None
    if P == Q: m = (3 * P[0]**2 + c.a) * pow(2 * P[1], -1, c.p)   # tangent
    else:      m = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, c.p)      # chord
    x = (m * m - P[0] - Q[0]) % c.p
    return x, (m * (P[0] - x) - P[1]) % c.p

def mul(c, k, P):
    """Double-and-add."""
    R = None
    while k:
        if k & 1: R = add(c, R, P)
        P = add(c, P, P); k >>= 1
    return R

def public_key(d, c=SECP256K1):
    return mul(c, d, c.G)

def hash_int(msg):
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")

def rfc6979_k(d, msg, c):
    """Deterministic nonce (RFC 6979, SHA-256, 256-bit order)."""
    x = d.to_bytes(32, "big")
    h = (hash_int(msg) % c.n).to_bytes(32, "big")
    mac = lambda key, data: hmac.new(key, data, hashlib.sha256).digest()
    V, K = b"\x01" * 32, b"\x00" * 32
    for byte in (b"\x00", b"\x01"):
        K = mac(K, V + byte + x + h); V = mac(K, V)
    while True:
        V = mac(K, V); k = int.from_bytes(V, "big")
        if 1 <= k < c.n: return k
        K = mac(K, V + b"\x00"); V = mac(K, V)

def sign(d, msg, c=SECP256K1, k=None, low_s=True):
    """k is only passed by hand to demonstrate the nonce-reuse attack."""
    k = k or rfc6979_k(d, msg, c)
    r = mul(c, k, c.G)[0] % c.n
    s = pow(k, -1, c.n) * (hash_int(msg) + r * d) % c.n
    assert r and s
    if low_s and s > c.n // 2: s = c.n - s
    return r, s

def verify(Q, msg, sig, c=SECP256K1, low_s=True):
    r, s = sig
    if not (0 < r < c.n and 0 < s < c.n): return False
    if low_s and s > c.n // 2: return False
    if Q is None or (Q[1]**2 - Q[0]**3 - c.a * Q[0] - c.b) % c.p: return False
    w = pow(s, -1, c.n)
    R = add(c, mul(c, hash_int(msg) * w % c.n, c.G), mul(c, r * w % c.n, Q))
    return R is not None and R[0] % c.n == r
