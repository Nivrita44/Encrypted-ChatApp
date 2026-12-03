
import unittest
import secrets

from cryptography.exceptions import InvalidTag

from crypto.encryption import (
    encrypt_message,
    decrypt_message
)


class TestAESGCMEncryption(unittest.TestCase):

    def setUp(self):
        self.aes_key = secrets.token_bytes(32)
        self.session_id = "test-session-123"

    def test_encrypt_and_decrypt(self):

        original_message = "Hello Bob!"

        nonce, ciphertext = encrypt_message(
            original_message,
            self.aes_key,
            self.session_id
        )

        decrypted_message = decrypt_message(
            nonce,
            ciphertext,
            self.aes_key,
            self.session_id
        )

        self.assertEqual(
            original_message,
            decrypted_message
        )

        print("AES-GCM encryption/decryption: PASSED")

    def test_nonce_length(self):

        nonce, ciphertext = encrypt_message(
            "Test message",
            self.aes_key,
            self.session_id
        )

        self.assertEqual(len(nonce), 12)

        print("12-byte nonce test: PASSED")

    def test_different_nonces(self):

        nonce1, _ = encrypt_message(
            "Message one",
            self.aes_key,
            self.session_id
        )

        nonce2, _ = encrypt_message(
            "Message two",
            self.aes_key,
            self.session_id
        )

        self.assertNotEqual(nonce1, nonce2)

        print("Nonce uniqueness test: PASSED")

    def test_tampered_ciphertext(self):

        nonce, ciphertext = encrypt_message(
            "Important message",
            self.aes_key,
            self.session_id
        )

        tampered = bytearray(ciphertext)
        tampered[0] ^= 1

        with self.assertRaises(InvalidTag):
            decrypt_message(
                nonce,
                bytes(tampered),
                self.aes_key,
                self.session_id
            )

        print("Tampered ciphertext rejection: PASSED")

    def test_wrong_key(self):

        nonce, ciphertext = encrypt_message(
            "Secret message",
            self.aes_key,
            self.session_id
        )

        wrong_key = secrets.token_bytes(32)

        with self.assertRaises(InvalidTag):
            decrypt_message(
                nonce,
                ciphertext,
                wrong_key,
                self.session_id
            )

        print("Wrong AES key rejection: PASSED")

    def test_wrong_session_id(self):

        nonce, ciphertext = encrypt_message(
            "Session message",
            self.aes_key,
            self.session_id
        )

        with self.assertRaises(InvalidTag):
            decrypt_message(
                nonce,
                ciphertext,
                self.aes_key,
                "different-session"
            )

        print("Session authentication test: PASSED")

    def test_unicode_message(self):

        original_message = "Hello Bob! শুভেচ্ছা।"

        nonce, ciphertext = encrypt_message(
            original_message,
            self.aes_key,
            self.session_id
        )

        decrypted_message = decrypt_message(
            nonce,
            ciphertext,
            self.aes_key,
            self.session_id
        )

        self.assertEqual(
            original_message,
            decrypted_message
        )

        print("Unicode message encryption: PASSED")


if __name__ == "__main__":
    unittest.main()
