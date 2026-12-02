
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa

from crypto.key_exchange import (
    generate_aes_key,
    encrypt_session_key,
    decrypt_session_key
)


class TestSecureKeyTransport(unittest.TestCase):

    def setUp(self):
        # Generate Bob's RSA encryption key pair for testing
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        self.public_key = self.private_key.public_key()

    def test_encrypt_and_decrypt_session_key(self):
        aes_key = generate_aes_key()

        encrypted_key = encrypt_session_key(
            aes_key,
            self.public_key
        )

        decrypted_key = decrypt_session_key(
            encrypted_key,
            self.private_key
        )

        self.assertEqual(aes_key, decrypted_key)

        print("AES key encryption/decryption test: PASSED")

    def test_encrypted_key_is_not_plaintext(self):
        aes_key = generate_aes_key()

        encrypted_key = encrypt_session_key(
            aes_key,
            self.public_key
        )

        self.assertNotEqual(aes_key, encrypted_key)

        print("Encrypted key confidentiality test: PASSED")

    def test_wrong_private_key_cannot_decrypt(self):
        aes_key = generate_aes_key()

        encrypted_key = encrypt_session_key(
            aes_key,
            self.public_key
        )

        another_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        with self.assertRaises(Exception):
            decrypt_session_key(
                encrypted_key,
                another_private_key
            )

        print("Wrong private key rejection test: PASSED")


if __name__ == "__main__":
    unittest.main()
