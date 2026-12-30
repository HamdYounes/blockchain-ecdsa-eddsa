"""Run: python demo.py  (chain, attacks, benchmarks)"""
import time, ecdsa, ed25519
from blockchain import Wallet, Blockchain

alice, bob = Wallet("ecdsa"), Wallet("eddsa")
chain = Blockchain({alice.pk: 100, bob.pk: 50})
tx = alice.pay(bob.pk, 30, 0)
chain.add_block([tx, bob.pay(alice.pk, 5, 0)])
print("chain valid:", chain.is_valid())

print("\n-- Replay")
try: chain.add_block([tx]); print("accepted")
except ValueError as e: print("rejected:", e)

print("\n-- Tampering")
tx.amount = 90; print("chain valid:", chain.is_valid()); tx.amount = 30

print("\n-- ECDSA nonce reuse")
n, key, k = ecdsa.SECP256K1.n, alice.sk, 123456789
m1, m2 = b"pay 1", b"pay 2"
r, s1 = ecdsa.sign(key, m1, k=k, low_s=False)
_, s2 = ecdsa.sign(key, m2, k=k, low_s=False)
z1, z2 = ecdsa.hash_int(m1), ecdsa.hash_int(m2)
found_k = (z1 - z2) * pow(s1 - s2, -1, n) % n
found = (s1 * found_k - z1) * pow(r, -1, n) % n
print("private key recovered:", found == key)

print("\n-- Malleability")
Q = ecdsa.public_key(key)
r, s = ecdsa.sign(key, m1)
print("(r, n-s) without low-s:", ecdsa.verify(Q, m1, (r, n - s), low_s=False))
print("(r, n-s) with low-s:   ", ecdsa.verify(Q, m1, (r, n - s)))

print("\n-- Benchmarks (average ms, 100 runs)")
def bench(f):
    t = time.perf_counter()
    for _ in range(100): f()
    return (time.perf_counter() - t) * 10
msg, sk = b"benchmark", bytes(range(32))
es, ep = ecdsa.sign(key, msg), ed25519.public_key(sk)
eds = ed25519.sign(sk, msg)
for name, fs in [("ECDSA", (lambda: ecdsa.public_key(key), lambda: ecdsa.sign(key, msg), lambda: ecdsa.verify(Q, msg, es))),
                 ("EdDSA", (lambda: ed25519.public_key(sk), lambda: ed25519.sign(sk, msg), lambda: ed25519.verify(ep, msg, eds)))]:
    print(name, "keygen %.2f  sign %.2f  verify %.2f" % tuple(map(bench, fs)))
print("sizes (bytes): private 32/32, public 33/32, signature 64/64 (ECDSA/EdDSA)")

print("\n-- Block validation throughput")
for w in (Wallet("ecdsa"), Wallet("eddsa")):
    c = Blockchain({w.pk: 100}, difficulty=2)
    c.add_block([w.pay("x", 1, i) for i in range(100)])
    t = time.perf_counter(); c.state()
    print(w.scheme, "%.0f tx/s" % (100 / (time.perf_counter() - t)))
