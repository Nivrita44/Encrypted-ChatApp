
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


# Generate an RSA-2048 key pair
def generate_rsa_key_pair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    return private_key, public_key


# Save private key in encrypted PEM format
def save_private_key(private_key, filepath, password):

    pem_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    with open(filepath, "wb") as file:
        file.write(pem_data)


# Save public key in PEM format
def save_public_key(public_key, filepath):

    pem_data = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(filepath, "wb") as file:
        file.write(pem_data)


# Load private key
def load_private_key(filepath, password):

    with open(filepath, "rb") as file:
        private_key = serialization.load_pem_private_key(
            file.read(),
            password=password.encode("utf-8")
        )

    return private_key


# Load public key
def load_public_key(filepath):

    with open(filepath, "rb") as file:
        public_key = serialization.load_pem_public_key(
            file.read()
        )

    return public_key


# Generate and store a client's identity keys
def setup_identity(data_dir, password):

    if not password:
        raise ValueError("Password cannot be empty.")

    os.makedirs(data_dir, exist_ok=True)

    signing_private_path = os.path.join(
        data_dir, "signing_private.pem"
    )
    signing_public_path = os.path.join(
        data_dir, "signing_public.pem"
    )

    encryption_private_path = os.path.join(
        data_dir, "encryption_private.pem"
    )
    encryption_public_path = os.path.join(
        data_dir, "encryption_public.pem"
    )

    private_paths = [
        signing_private_path,
        encryption_private_path
    ]

    public_paths = [
        signing_public_path,
        encryption_public_path
    ]

    all_paths = private_paths + public_paths

    # Check whether identity keys already exist
    if all(os.path.exists(path) for path in all_paths):

        signing_private = load_private_key(
            signing_private_path, password
        )

        encryption_private = load_private_key(
            encryption_private_path, password
        )

        signing_public = load_public_key(signing_public_path)
        encryption_public = load_public_key(encryption_public_path)

        # Verify that stored public keys match private keys
        if signing_private.public_key().public_numbers() != signing_public.public_numbers():
            raise ValueError("Signing key pair does not match.")

        if encryption_private.public_key().public_numbers() != encryption_public.public_numbers():
            raise ValueError("Encryption key pair does not match.")

        print("Existing identity keys loaded successfully.")

    elif any(os.path.exists(path) for path in all_paths):
        raise RuntimeError(
            "Incomplete identity files found. Restore or investigate them "
            "before generating new keys."
        )

    else:

        print("Generating new RSA identity keys...")

        # Generate signing key pair
        signing_private, signing_public = generate_rsa_key_pair()

        # Generate encryption key pair
        encryption_private, encryption_public = generate_rsa_key_pair()

        # Save private keys with password protection
        save_private_key(
            signing_private, signing_private_path, password
        )

        save_private_key(
            encryption_private, encryption_private_path, password
        )

        # Save public keys
        save_public_key(signing_public, signing_public_path)
        save_public_key(encryption_public, encryption_public_path)

        print("New identity keys generated and saved.")

    return {
        "signing_private": signing_private,
        "signing_public": signing_public,
        "encryption_private": encryption_private,
        "encryption_public": encryption_public
    }
