import os
import sys
import tempfile
import unittest

from phe import paillier

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from aggregation_server.aggregator import AggregationServer
from key_authority.authority import KeyAuthority
from organization.collector import generate_threat_vector
from organization.encryptor import Encryptor
from organization.hashing import hash_ip


class TestSystemComponents(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.public_key, cls.private_key = paillier.generate_paillier_keypair(n_length=1024)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = directory.name

    def encrypt(self, vector):
        return Encryptor(self.public_key).encrypt_vector(vector)

    def totals(self, server):
        return {k: self.private_key.decrypt(v) for k, v in server.get_aggregated_vector().items()}

    def test_collector(self):
        path = os.path.join(self.tmp, "logs.csv")
        with open(path, "w") as f:
            f.write("timestamp,ip\nx,192.168.1.1\nx,10.0.0.1\nx,192.168.1.1\n")
        self.assertEqual(generate_threat_vector(path), {"192.168.1.1": 2, "10.0.0.1": 1})
        self.assertEqual(generate_threat_vector(os.path.join(self.tmp, "missing.csv")), {})
        empty = os.path.join(self.tmp, "empty.csv")
        open(empty, "w").close()
        self.assertEqual(generate_threat_vector(empty), {})

    def test_batched_release(self):
        server = AggregationServer(self.public_key, min_contributors=3)
        server.add_submission("a", self.encrypt({"x": 5}))
        server.add_submission("a", self.encrypt({"x": 1}))  # same organization counts once
        server.add_submission("b", self.encrypt({"x": 3, "y": 7}))
        self.assertEqual(self.totals(server), {})
        self.assertEqual(server.pending_contributors(), 2)

        server.add_submission("c", self.encrypt({"y": 1}))
        self.assertEqual(self.totals(server), {"x": 9, "y": 8})

        self.assertEqual(server.get_organization_counts(), {"x": 2, "y": 2})

        server.add_submission("a", self.encrypt({"x": 100}))  # next batch stays hidden
        self.assertEqual(self.totals(server), {"x": 9, "y": 8})

    def test_state_survives_restart(self):
        path = os.path.join(self.tmp, "state.json")
        server = AggregationServer(self.public_key, min_contributors=2, state_path=path)
        server.add_submission("a", self.encrypt({"x": 2}))
        server = AggregationServer(self.public_key, min_contributors=2, state_path=path)
        server.add_submission("b", self.encrypt({"x": 3}))
        self.assertEqual(self.totals(server), {"x": 5})
        self.assertEqual(server.get_organization_counts(), {"x": 2})

        other_key, _ = paillier.generate_paillier_keypair(n_length=1024)
        with self.assertRaises(ValueError):
            AggregationServer(other_key, state_path=path)

    def test_keys_persist_and_bad_totals_are_skipped(self):
        first = KeyAuthority(key_length=1024, keys_dir=self.tmp)
        second = KeyAuthority(key_length=1024, keys_dir=self.tmp)
        public_key = first.get_public_key()
        self.assertEqual(public_key.n, second.get_public_key().n)
        vector = {"ok": public_key.encrypt(4), "negative": public_key.encrypt(-1)}
        self.assertEqual(second.decrypt_vector(vector), {"ok": 4})

    def test_hashing(self):
        self.assertEqual(hash_ip(" 2001:DB8:0::1 ", "s"), hash_ip("2001:db8::1", "s"))
        self.assertNotEqual(hash_ip("8.8.8.8", "s"), hash_ip("8.8.8.8", "t"))
        with self.assertRaises(ValueError):
            hash_ip("not-an-ip", "s")


if __name__ == "__main__":
    unittest.main()
