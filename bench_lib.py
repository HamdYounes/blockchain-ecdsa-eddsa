"""Speed: our code vs the cryptography library. Run: python bench_lib.py"""
import time
from cryptography.hazmat.primitives.asymmetric import ec, ed25519 as lib, utils
from cryptography.hazmat.primitives import hashes
import ecdsa, ed25519

def bench(f, runs):
    t = time.perf_counter()
    for _ in range(runs): f()
    return (time.perf_counter() - t) * 1000 / runs      # ms

msg, d, sk = b"benchmark", 0x1234567890ABCDEF ** 4 % ecdsa.SECP256K1.n, bytes(range(32))
alg = ec.ECDSA(hashes.SHA256())

Q, sig = ecdsa.public_key(d), ecdsa.sign(d, msg)
key = ec.derive_private_key(d, ec.SECP256K1())
pub, der = key.public_key(), utils.encode_dss_signature(*sig)

pk, esig = ed25519.public_key(sk), ed25519.sign(sk, msg)
ekey = lib.Ed25519PrivateKey.from_private_bytes(sk)
epub = ekey.public_key()

tests = [
    ("ECDSA keygen", lambda: ecdsa.public_key(d), lambda: ec.derive_private_key(d, ec.SECP256K1()).public_key()),
    ("ECDSA sign", lambda: ecdsa.sign(d, msg), lambda: key.sign(msg, alg)),
    ("ECDSA verify", lambda: ecdsa.verify(Q, msg, sig), lambda: pub.verify(der, msg, alg)),
    ("EdDSA keygen", lambda: ed25519.public_key(sk), lambda: lib.Ed25519PrivateKey.from_private_bytes(sk).public_key()),
    ("EdDSA sign", lambda: ed25519.sign(sk, msg), lambda: ekey.sign(msg)),
    ("EdDSA verify", lambda: ed25519.verify(pk, msg, esig), lambda: epub.verify(esig, msg)),
]
print(f"{'operation':14}{'ours (ms)':>11}{'library (ms)':>14}{'ratio':>8}")
for name, ours, ref in tests:
    a, b = bench(ours, 200), bench(ref, 2000)
    print(f"{name:14}{a:11.2f}{b:14.3f}{a / b:7.0f}x")
