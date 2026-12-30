# Blockchain with ECDSA and EdDSA (ARMO, M1 SSI)
Python 3.8+. `pip install cryptography` (used only by the tests).

    python -m unittest -v
    python demo.py
    python bench_lib.py

- ecdsa.py: secp256k1, RFC 6979 nonces, low-s
- ed25519.py: RFC 8032
- blockchain.py: transactions, Merkle root, proof of work, validation
- demo.py: replay, tampering, nonce reuse, malleability, benchmarks
- test_all.py: RFC vectors, library comparison, chain tests

Educational code: not constant time, no network, do not use with real money.
