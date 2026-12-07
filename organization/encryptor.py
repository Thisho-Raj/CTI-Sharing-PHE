from phe import paillier
from typing import Dict
from .collector import generate_threat_vector

class Encryptor:
    def __init__(self, public_key):
        self.public_key = public_key

    def encrypt_vector(self, threat_vector: Dict[str, int]) -> Dict[str, paillier.EncryptedNumber]:
        """
        Encrypts the values of a threat vector.

        Args:
            threat_vector (Dict[str, int]): A dictionary with plaintext counts.

        Returns:
            Dict[str, paillier.EncryptedNumber]: A dictionary with encrypted counts.
        """
        encrypted_vector = {}
        for ioc, count in threat_vector.items():
            encrypted_vector[ioc] = self.public_key.encrypt(count)
        return encrypted_vector

def main():
    """Demonstrates the encryption of a threat vector."""
    # 1. In a real system, the public key would be fetched from the Key Authority.
    #    For this demonstration, we generate it locally.
    public_key, private_key = paillier.generate_paillier_keypair(n_length=2048)

    # 2. Initialize the encryptor with the public key.
    encryptor = Encryptor(public_key)

    # 3. Get a sample threat vector from the collector.
    #    (Adjust path for direct execution if needed)
    file_path = "data/org1_logs.csv"
    threat_vector = generate_threat_vector(file_path)
    print("=== Original Threat Vector ===\n", threat_vector, "\n")

    # 4. Encrypt the vector.
    encrypted_vector = encryptor.encrypt_vector(threat_vector)
    print("=== Encrypted Threat Vector (Ciphertext) ===\n", encrypted_vector, "\n")

    # 5. Verify by decrypting (this part would happen at the Key Authority).
    decrypted_vector = {}
    for ioc, encrypted_count in encrypted_vector.items():
        decrypted_vector[ioc] = private_key.decrypt(encrypted_count)
    
    print("=== Verification (Decrypted Vector) ===\n", decrypted_vector, "\n")

    # Verify correctness
    assert threat_vector == decrypted_vector
    print("Encryption and decryption successful!")


if __name__ == "__main__":
    main()
