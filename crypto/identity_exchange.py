
import json
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature

from crypto.fingerprint import calculate_fingerprint


# Convert data into a consistent JSON byte representation
def canonical_json(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


# Create a signed public-key bundle
def create_public_bundle(
    signing_private_key,
    signing_public_key,
    encryption_public_key
):

    # Convert public keys into DER format
    signing_public_bytes = signing_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    encryption_public_bytes = encryption_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Encode public keys into Base64 for JSON transmission
    payload = {
        "version": 1,
        "signature_algorithm": "RSA-PSS-SHA256",
        "signing_public_key": base64.b64encode(
            signing_public_bytes
        ).decode("ascii"),

        "encryption_public_key": base64.b64encode(
            encryption_public_bytes
        ).decode("ascii")
    }

    # Convert the complete payload into canonical bytes
    payload_bytes = canonical_json(payload)

    # Sign the complete public-key bundle
    signature = signing_private_key.sign(
        payload_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Create the final bundle
    bundle = {
        "payload": payload,
        "signature": base64.b64encode(
            signature
        ).decode("ascii")
    }

    return bundle


# Verify a received public-key bundle
def verify_public_bundle(bundle):

    try:

        payload = bundle["payload"]

        if payload["version"] != 1:
            raise ValueError("Unsupported bundle version.")

        if payload["signature_algorithm"] != "RSA-PSS-SHA256":
            raise ValueError("Unsupported signature algorithm.")

        # Decode the public keys
        signing_public_bytes = base64.b64decode(
            payload["signing_public_key"],
            validate=True
        )

        encryption_public_bytes = base64.b64decode(
            payload["encryption_public_key"],
            validate=True
        )

        # Load the public keys
        signing_public_key = serialization.load_der_public_key(
            signing_public_bytes
        )

        encryption_public_key = serialization.load_der_public_key(
            encryption_public_bytes
        )

        # Ensure both keys are RSA keys
        if not isinstance(signing_public_key, rsa.RSAPublicKey):
            raise ValueError("Signing key must be RSA.")

        if not isinstance(encryption_public_key, rsa.RSAPublicKey):
            raise ValueError("Encryption key must be RSA.")

        # Ensure the expected RSA key size
        if signing_public_key.key_size != 2048:
            raise ValueError("Invalid signing key size.")

        if encryption_public_key.key_size != 2048:
            raise ValueError("Invalid encryption key size.")

        # Decode the signature
        signature = base64.b64decode(
            bundle["signature"],
            validate=True
        )

        # Recreate the exact signed bytes
        payload_bytes = canonical_json(payload)

        # Verify the signature using the included signing public key
        signing_public_key.verify(
            signature,
            payload_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        # Calculate the signing key fingerprint
        fingerprint = calculate_fingerprint(
            signing_public_key
        )

        return {
            "valid": True,
            "signing_public_key": signing_public_key,
            "encryption_public_key": encryption_public_key,
            "fingerprint": fingerprint
        }

    except InvalidSignature:
        raise ValueError("Public-key bundle signature is invalid.")

    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(
            f"Invalid public-key bundle: {error}"
        ) from error
