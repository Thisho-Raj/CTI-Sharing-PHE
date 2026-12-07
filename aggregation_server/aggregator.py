import json
import os
import threading
from pathlib import Path
from typing import Dict, Optional

from phe import paillier

EncryptedVector = Dict[str, paillier.EncryptedNumber]


class AggregationServer:
    """
    Sums encrypted threat vectors without being able to read the counts.

    Uploads collect in a pending batch. The batch is added to the released totals
    only once `min_contributors` different organizations are in it, so the
    difference between two readings never comes from a single organization.
    """

    def __init__(self, public_key, min_contributors: int = 3, state_path: Optional[Path] = None):
        self.public_key = public_key
        self.min_contributors = min_contributors
        self.state_path = Path(state_path) if state_path else None
        self._released: EncryptedVector = {}
        self._pending: EncryptedVector = {}
        self._pending_orgs = set()
        # Which organizations reported each IoC, so each one is counted only once
        self._released_reporters: Dict[str, set] = {}
        self._pending_reporters: Dict[str, set] = {}
        self._lock = threading.Lock()
        if self.state_path and self.state_path.exists():
            self._load()

    @staticmethod
    def _add(totals: EncryptedVector, vector: EncryptedVector):
        """Homomorphic addition of `vector` into `totals`."""
        for ioc, encrypted_count in vector.items():
            if ioc in totals:
                totals[ioc] = totals[ioc] + encrypted_count
            else:
                totals[ioc] = encrypted_count

    def add_submission(self, org_id: str, vector: EncryptedVector):
        with self._lock:
            self._add(self._pending, vector)
            self._pending_orgs.add(org_id)
            for ioc in vector:
                self._pending_reporters.setdefault(ioc, set()).add(org_id)
            if len(self._pending_orgs) >= self.min_contributors:
                self._add(self._released, self._pending)
                for ioc, orgs in self._pending_reporters.items():
                    self._released_reporters.setdefault(ioc, set()).update(orgs)
                self._pending_reporters = {}
                self._pending = {}
                self._pending_orgs = set()
            if self.state_path:
                self._save()

    def get_aggregated_vector(self) -> EncryptedVector:
        """Returns the released totals only."""
        with self._lock:
            return dict(self._released)

    def get_organization_counts(self) -> Dict[str, int]:
        """Returns how many different organizations reported each released IoC."""
        with self._lock:
            return {ioc: len(orgs) for ioc, orgs in self._released_reporters.items()}

    def pending_contributors(self) -> int:
        with self._lock:
            return len(self._pending_orgs)

    def _save(self):
        def serialize(vector):
            return {ioc: value.ciphertext(be_secure=False) for ioc, value in vector.items()}

        def serialize_reporters(reporters):
            return {ioc: sorted(orgs) for ioc, orgs in reporters.items()}

        state = {
            "n": self.public_key.n,
            "released": serialize(self._released),
            "pending": serialize(self._pending),
            "pending_orgs": sorted(self._pending_orgs),
            "released_reporters": serialize_reporters(self._released_reporters),
            "pending_reporters": serialize_reporters(self._pending_reporters),
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_path.with_suffix(".tmp")
        with open(tmp_path, "w") as f:
            json.dump(state, f)
        os.replace(tmp_path, self.state_path)

    def _load(self):
        def deserialize(vector):
            return {ioc: paillier.EncryptedNumber(self.public_key, c) for ioc, c in vector.items()}

        with open(self.state_path) as f:
            state = json.load(f)
        if state["n"] != self.public_key.n:
            raise ValueError(
                f"{self.state_path} was encrypted with a different key. Move or delete it."
            )
        self._released = deserialize(state["released"])
        self._pending = deserialize(state["pending"])
        self._pending_orgs = set(state["pending_orgs"])
        # State files written before severity scoring have no reporter lists
        self._released_reporters = {
            ioc: set(orgs) for ioc, orgs in state.get("released_reporters", {}).items()}
        self._pending_reporters = {
            ioc: set(orgs) for ioc, orgs in state.get("pending_reporters", {}).items()}


def main():
    """Demonstrates secure aggregation of encrypted vectors."""
    public_key, private_key = paillier.generate_paillier_keypair(n_length=2048)
    vectors = {
        "org1": {"8.8.8.8": 10, "1.1.1.1": 5},
        "org2": {"8.8.8.8": 3, "7.7.7.7": 4},
        "org3": {"1.1.1.1": 8},
    }

    aggregator = AggregationServer(public_key)
    for org_id, vector in vectors.items():
        aggregator.add_submission(org_id, {ioc: public_key.encrypt(c) for ioc, c in vector.items()})

    result = {ioc: private_key.decrypt(v) for ioc, v in aggregator.get_aggregated_vector().items()}
    print("Decrypted totals:", result)
    assert result == {"8.8.8.8": 13, "1.1.1.1": 13, "7.7.7.7": 4}
    print("Secure aggregation successful!")


if __name__ == "__main__":
    main()
