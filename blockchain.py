"""Minimal account-based blockchain with two signature schemes."""
import hashlib, json, secrets
from dataclasses import dataclass, asdict
import ecdsa, ed25519

def sha(b): return hashlib.sha256(b).digest()

class Wallet:
    def __init__(self, scheme):
        self.scheme = scheme
        if scheme == "ecdsa":
            self.sk = secrets.randbelow(ecdsa.SECP256K1.n - 1) + 1
            x, y = ecdsa.public_key(self.sk)
            self.pk = (bytes([2 + (y & 1)]) + x.to_bytes(32, "big")).hex()
        elif scheme == "eddsa":
            self.sk = secrets.token_bytes(32)
            self.pk = ed25519.public_key(self.sk).hex()
        else:
            raise ValueError("unknown scheme")

    def pay(self, to, amount, nonce):
        tx = Transaction(self.scheme, self.pk, to, amount, nonce)
        if self.scheme == "ecdsa":
            r, s = ecdsa.sign(self.sk, tx.message())
            tx.signature = (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
        else:
            tx.signature = ed25519.sign(self.sk, tx.message()).hex()
        return tx

def decompress(pk):
    c = ecdsa.SECP256K1
    if len(pk) != 33 or pk[0] not in (2, 3): raise ValueError("bad key")
    x = int.from_bytes(pk[1:], "big")
    y = pow((x**3 + 7) % c.p, (c.p + 1) // 4, c.p)
    if x >= c.p or (y * y - x**3 - 7) % c.p: raise ValueError("not on curve")
    return x, y if y & 1 == pk[0] & 1 else c.p - y

@dataclass
class Transaction:
    scheme: str
    sender: str
    recipient: str
    amount: int
    nonce: int          # account nonce: protects against replay
    signature: str = ""

    def message(self):
        fields = ["ARMO-CHAIN", self.scheme, self.sender, self.recipient, self.amount, self.nonce]
        return json.dumps(fields).encode()

    def verify(self):
        try:
            pk, sig = bytes.fromhex(self.sender), bytes.fromhex(self.signature)
            if self.scheme == "eddsa":
                return ed25519.verify(pk, self.message(), sig)
            if self.scheme == "ecdsa" and len(sig) == 64:
                rs = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
                return ecdsa.verify(decompress(pk), self.message(), rs)
        except ValueError:
            pass
        return False

    def txid(self):
        return sha(json.dumps(asdict(self), sort_keys=True).encode())

def merkle_root(txs):
    # prefixes separate leaves from inner nodes; an odd node moves up unchanged
    level = [sha(b"\x00" + t.txid()) for t in txs] or [sha(b"")]
    while len(level) > 1:
        nxt = [sha(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2: nxt.append(level[-1])
        level = nxt
    return level[0].hex()

@dataclass
class Block:
    index: int
    previous: str
    txs: list
    root: str
    pow_nonce: int = 0

    def hash(self):
        header = json.dumps([self.index, self.previous, self.root, self.pow_nonce])
        return sha(header.encode()).hex()

class Blockchain:
    def __init__(self, funding, difficulty=4):
        self.funding = dict(funding)       # initial balances (genesis)
        self.difficulty = difficulty
        genesis_root = sha(json.dumps(self.funding, sort_keys=True).encode()).hex()
        self.genesis = self.mine(Block(0, "0" * 64, [], genesis_root))
        self.blocks = [self.genesis]

    def mine(self, block):
        while not block.hash().startswith("0" * self.difficulty):
            block.pow_nonce += 1
        return block

    def apply(self, txs, balances, nonces):
        for t in txs:
            if type(t.amount) is not int or t.amount <= 0: raise ValueError("bad amount")
            if not t.verify(): raise ValueError("bad signature")
            if t.nonce != nonces.get(t.sender, 0): raise ValueError("bad nonce (replay?)")
            if balances.get(t.sender, 0) < t.amount: raise ValueError("insufficient funds")
            balances[t.sender] -= t.amount
            balances[t.recipient] = balances.get(t.recipient, 0) + t.amount
            nonces[t.sender] = t.nonce + 1

    def state(self):
        """Validate the whole chain and return (balances, nonces)."""
        balances, nonces = dict(self.funding), {}
        if self.blocks[0] != self.genesis: raise ValueError("bad genesis")
        for i, b in enumerate(self.blocks[1:], 1):
            if b.index != i or b.previous != self.blocks[i - 1].hash(): raise ValueError("broken link")
            if b.root != merkle_root(b.txs): raise ValueError("bad Merkle root")
            if not b.hash().startswith("0" * self.difficulty): raise ValueError("bad proof of work")
            self.apply(b.txs, balances, nonces)
        return balances, nonces

    def add_block(self, txs):
        self.apply(txs, *self.state())     # reject before mining
        b = Block(len(self.blocks), self.blocks[-1].hash(), list(txs), merkle_root(txs))
        self.blocks.append(self.mine(b))

    def is_valid(self):
        try: self.state(); return True
        except ValueError: return False
