import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Dict, Optional

from phe import paillier

logger = logging.getLogger(__name__)


class KeyAuthority:
    def __init__(self, key_length: int = 2048, keys_dir: Optional[Path] = None):
        """
        Loads the key pair stored in keys_dir, or generates one and saves it there.
        Without keys_dir the key pair exists only in memory.
        """
        path = Path(keys_dir) / "paillier_keypair.json" if keys_dir else None
        if path and path.exists():
            self._load(path)
            return
        self.public_key, self.private_key = paillier.generate_paillier_keypair(n_length=key_length)
        if path:
            self._save(path)

    def _save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"p": self.private_key.p, "q": self.private_key.q}, f)

    def _load(self, path: Path):
        with open(path) as f:
            primes = json.load(f)
        self.public_key = paillier.PaillierPublicKey(primes["p"] * primes["q"])
        self.private_key = paillier.PaillierPrivateKey(self.public_key, primes["p"], primes["q"])

    def get_public_key(self) -> paillier.PaillierPublicKey:
        """Returns the public key."""
        return self.public_key

    def decrypt_vector(self, encrypted_vector: Dict[str, paillier.EncryptedNumber]) -> Dict[str, int]:
        """Decrypts an encrypted threat vector, leaving out totals that are not valid counts."""
        decrypted_vector = {}
        for ioc, enc_count in encrypted_vector.items():
            try:
                count = self.private_key.decrypt(enc_count)
            except OverflowError:
                count = None
            if count is None or count < 0:
                logger.warning("Skipping invalid total for IoC %s", ioc)
                continue
            decrypted_vector[ioc] = count
        return decrypted_vector


def main():
    """Demonstrates the Key Authority's functionality with a throwaway key pair."""
    with tempfile.TemporaryDirectory() as keys_dir:
        public_key = KeyAuthority(keys_dir=keys_dir).get_public_key()
        data = {"8.8.8.8": 13, "1.1.1.1": 13}
        encrypted = {ioc: public_key.encrypt(count) for ioc, count in data.items()}
        decrypted = KeyAuthority(keys_dir=keys_dir).decrypt_vector(encrypted)
    print("Decrypted:", decrypted)
    assert decrypted == data
    print("Key Authority functionality verified successfully!")


if __name__ == "__main__":
    main()
