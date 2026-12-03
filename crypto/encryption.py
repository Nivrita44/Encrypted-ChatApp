
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_message(plaintext, aes_key, session_id):
    """
    Encrypt a plaintext message using AES-256-GCM.

    Returns:
        nonce: Unique 12-byte nonce
        ciphertext: Encrypted message with authentication tag
    """

    if len(aes_key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    if not isinstance(plaintext, str):
        raise TypeError("Message must be a string.")

    # Generate a unique 12-byte nonce
    nonce = secrets.token_bytes(12)

    # Session ID is authenticated but not encrypted
    aad = session_id.encode("utf-8")

    # Create AES-GCM cipher
    aesgcm = AESGCM(aes_key)

    # Encrypt the message
    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad
    )

    return nonce, ciphertext


def decrypt_message(nonce, ciphertext, aes_key, session_id):
    """
    Decrypt and authenticate an AES-256-GCM message.
    """

    if len(aes_key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    if len(nonce) != 12:
        raise ValueError("AES-GCM requires a 12-byte nonce.")

    aad = session_id.encode("utf-8")

    aesgcm = AESGCM(aes_key)

    # Decryption automatically verifies the authentication tag.
    # Invalid or modified ciphertext raises InvalidTag.
    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        aad
    )

    return plaintext.decode("utf-8")
