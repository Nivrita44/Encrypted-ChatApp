
import hashlib

from cryptography.hazmat.primitives import serialization


def calculate_fingerprint(public_key):

    # Convert public key into standard DER format
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Generate SHA-256 hash
    fingerprint = hashlib.sha256(public_key_bytes).hexdigest().upper()

    return fingerprint


def format_fingerprint(fingerprint):

    # Divide fingerprint into groups of four characters
    groups = [
        fingerprint[i:i+4]
        for i in range(0, len(fingerprint), 4)
    ]

    return ":".join(groups)


def display_fingerprint(public_key):

    fingerprint = calculate_fingerprint(public_key)

    formatted = format_fingerprint(fingerprint)

    print("\nSHA-256 Public Key Fingerprint:")
    print(formatted)

    return fingerprint
