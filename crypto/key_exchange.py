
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
