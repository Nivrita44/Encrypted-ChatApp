
import unittest

from crypto.key_exchange import (
    generate_aes_key,
    generate_session_id,
    generate_nonce,
    create_session,
    generate_session_key
)


class TestKeyGeneration(unittest.TestCase):

    def test_aes_key_length(self):

        key = generate_aes_key()

        self.assertEqual(len(key), 32)

        print("AES-256 key length test: PASSED")

    def test_aes_keys_are_different(self):

        key1 = generate_aes_key()
        key2 = generate_aes_key()

        self.assertNotEqual(key1, key2)

        print("AES key randomness test: PASSED")

    def test_session_id(self):

        session1 = generate_session_id()
        session2 = generate_session_id()

        self.assertNotEqual(session1, session2)

        print("Session ID uniqueness test: PASSED")

    def test_nonce_length(self):

        nonce = generate_nonce()

        self.assertEqual(len(nonce), 32)

        print("Nonce length test: PASSED")

    def test_nonces_are_different(self):

        nonce1 = generate_nonce()
        nonce2 = generate_nonce()

        self.assertNotEqual(nonce1, nonce2)

        print("Nonce randomness test: PASSED")

    def test_create_session(self):

        session = create_session()

        self.assertIsNotNone(session["session_id"])
        self.assertEqual(len(session["nonce_a"]), 32)
        self.assertIsNone(session["nonce_b"])
        self.assertIsNone(session["aes_key"])

        print("Session creation test: PASSED")

    def test_generate_session_key(self):

        session = create_session()

        key = generate_session_key(session)

        self.assertEqual(len(key), 32)
        self.assertEqual(session["aes_key"], key)

        print("Session AES key generation test: PASSED")

    def test_prevent_key_regeneration(self):

        session = create_session()

        generate_session_key(session)

        with self.assertRaises(ValueError):
            generate_session_key(session)

        print("Duplicate key generation prevention test: PASSED")


if __name__ == "__main__":
    unittest.main()
