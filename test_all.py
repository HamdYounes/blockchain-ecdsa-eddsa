import unittest, ecdsa, ed25519
from blockchain import Wallet, Blockchain
h = bytes.fromhex

class Tests(unittest.TestCase):
    def test_rfc6979_p256(self):
        x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        self.assertEqual(ecdsa.sign(x, b"sample", ecdsa.P256, low_s=False),
            (0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
             0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8))

    def test_rfc8032_vector1(self):
        sk = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertEqual(ed25519.public_key(sk), pk)
        self.assertEqual(ed25519.sign(sk, b""), sig)
        self.assertTrue(ed25519.verify(pk, b"", sig))
        self.assertFalse(ed25519.verify(pk, b"x", sig))

    def test_against_library(self):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519 as lib, utils
        from cryptography.hazmat.primitives import hashes
        sk, msg = bytes(range(32)), b"compare"
        ref = lib.Ed25519PrivateKey.from_private_bytes(sk)
        self.assertEqual(ed25519.sign(sk, msg), ref.sign(msg))
        key = ec.derive_private_key(12345, ec.SECP256K1())
        r, s = ecdsa.sign(12345, msg)
        key.public_key().verify(utils.encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))

    def test_chain(self):
        for scheme in ("ecdsa", "eddsa"):
            w = Wallet(scheme)
            c = Blockchain({w.pk: 10}, difficulty=2)
            tx = w.pay("bob", 4, 0)
            c.add_block([tx])
            self.assertTrue(c.is_valid())
            for bad in (tx, w.pay("bob", 100, 1), w.pay("bob", -1, 1)):
                with self.assertRaises(ValueError): c.add_block([bad])
            tx.amount = 5
            self.assertFalse(c.is_valid())

if __name__ == "__main__":
    unittest.main()
