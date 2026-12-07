"""An organization's side of the protocol: collect, hash, encrypt, upload."""
from collections import Counter

import requests
from phe import paillier

from .collector import generate_threat_vector
from .encryptor import Encryptor
from .hashing import hash_ip


def submit_logs(file_path: str, api_url: str, api_key: str, sharing_secret: str) -> int:
    """Uploads the threat vector for one log file and returns the number of IoCs sent."""
    hashed = Counter()
    for ip, count in generate_threat_vector(file_path).items():
        try:
            hashed[hash_ip(ip, sharing_secret)] += count
        except ValueError:
            print(f"Skipping invalid IP address: {ip!r}")
    if not hashed:
        raise ValueError(f"No valid IP addresses found in {file_path}")

    response = requests.get(f"{api_url}/public_key", timeout=30)
    response.raise_for_status()
    public_key = paillier.PaillierPublicKey(n=response.json()["n"])

    encrypted = Encryptor(public_key).encrypt_vector(hashed)
    payload = {"data": {ioc: (public_key.n, value.ciphertext()) for ioc, value in encrypted.items()}}
    response = requests.post(f"{api_url}/upload", json=payload,
                             headers={"X-API-Key": api_key}, timeout=30)
    response.raise_for_status()
    return len(hashed)
