from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import secrets
import uuid


# Generate a random AES-256 master key
def generate_aes_key():

    aes_key = secrets.token_bytes(32)

    return aes_key


# Generate a unique session ID
def generate_session_id():

    session_id = str(uuid.uuid4())

    return session_id


# Generate a cryptographically secure nonce
def generate_nonce():

    nonce = secrets.token_bytes(32)

    return nonce


# Create a new key-establishment session
def create_session():

    session = {
        "session_id": generate_session_id(),
        "nonce_a": generate_nonce(),
        "nonce_b": None,
        "aes_key": None
    }

    return session


# Generate the AES key for an existing session
def generate_session_key(session):

    if session["aes_key"] is not None:
        raise ValueError("AES key has already been generated.")

    session["aes_key"] = generate_aes_key()

    return session["aes_key"]
def encrypt_session_key(aes_key, peer_public_key):
    """
    Encrypt the AES session key using the peer's RSA public key.
    """

    encrypted_key = peer_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return encrypted_key


def decrypt_session_key(encrypted_key, private_key):
    """
    Decrypt the received AES session key using the local RSA private key.
    """

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    if len(aes_key) != 32:
        raise ValueError("Invalid AES-256 session key length.")

    return aes_key