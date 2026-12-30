"""Ed25519 (RFC 8032) from scratch (educational: NOT constant time)."""
import hashlib

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493   # order of B
d = -121665 * pow(121666, -1, p) % p

def add(P, Q):
    """Unified, complete addition in extended coordinates (X, Y, Z, T)."""
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B_ = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B_ - A, D - C, D + C, B_ + A
    return E * F % p, G * H % p, F * G % p, E * H % p

def mul(k, P):
    R = (0, 1, 1, 0)          # neutral element
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R

def recover_x(y, sign):
    if y >= p: return None
    x2 = (y * y - 1) * pow(d * y * y + 1, -1, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p: x = x * pow(2, (p - 1) // 4, p) % p
    if (x * x - x2) % p or (x == 0 and sign): return None
    return p - x if x & 1 != sign else x

gy = 4 * pow(5, -1, p) % p
gx = recover_x(gy, 0)
B = (gx, gy, 1, gx * gy % p)

def encode(P):
    zi = pow(P[2], -1, p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

def decode(s):
    if len(s) != 32: return None
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)

def H(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")

def expand(sk):
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8       # clamping: multiple of the cofactor 8
    a |= 1 << 254
    return a, h[32:]

def public_key(sk):
    return encode(mul(expand(sk)[0], B))

def sign(sk, msg):
    a, prefix = expand(sk)
    A = encode(mul(a, B))
    r = H(prefix + msg) % L           # deterministic nonce
    R = encode(mul(r, B))
    S = (r + H(R + A + msg) * a) % L
    return R + S.to_bytes(32, "little")

def verify(pk, msg, sig):
    if len(sig) != 64: return False
    A, R = decode(pk), decode(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if A is None or R is None or S >= L: return False   # S < L: no malleability
    k = H(sig[:32] + pk + msg) % L
    return encode(mul(S, B)) == encode(add(R, mul(k, A)))
