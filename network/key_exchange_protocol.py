
import base64
import hashlib
import hmac
import json
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from crypto.key_exchange import (
    create_session,
    generate_session_key,
    encrypt_session_key,
    decrypt_session_key
)

from network.protocol import send_message, receive_message


def canonical_json(data):
    """Convert a dictionary into consistent JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def sign_offer(offer, signing_private_key):
    """Sign the key-exchange offer using RSA-PSS."""
    return signing_private_key.sign(
        canonical_json(offer),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify_offer_signature(offer, signature, peer_signing_public_key):
    """Verify Alice's signature using her verified public key."""
    try:
        peer_signing_public_key.verify(
            signature,
            canonical_json(offer),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True

    except Exception:
        return False


def create_confirmation(key, label, session_id, nonce_a, nonce_b):
    """Create an HMAC confirmation bound to this session."""
    confirmation_data = (
        label.encode("utf-8")
        + session_id.encode("utf-8")
        + nonce_a
        + nonce_b
    )

    return hmac.new(
        key,
        confirmation_data,
        hashlib.sha256
    ).digest()


def perform_key_exchange(sock, role, identity_keys, peer_identity):
    """
    Establish an AES-256 session key between Alice and Bob.

    Alice transports the key using Bob's RSA public key.
    Both parties confirm possession using HMAC-SHA256.
    """

    if not peer_identity or not peer_identity.get("verified"):
        raise ValueError("Peer identity must be verified first.")

    print("\n========== SECURE KEY EXCHANGE ==========")

    if role == "alice":

        # Step 1: Generate session information and AES key
        session = create_session()
        aes_key = generate_session_key(session)

        session_id = session["session_id"]
        nonce_a = session["nonce_a"]

        print("\nAES-256 session key generated.")

        # Step 2: Encrypt AES key using Bob's public encryption key
        encrypted_key = encrypt_session_key(
            aes_key,
            peer_identity["peer_encryption_public"]
        )

        # Step 3: Create the offer
        offer = {
            "type": "key_exchange_offer",
            "session_id": session_id,
            "nonce_a": base64.b64encode(nonce_a).decode("ascii"),
            "encrypted_key": base64.b64encode(
                encrypted_key
            ).decode("ascii")
        }

        # Step 4: Sign the offer
        signature = sign_offer(
            offer,
            identity_keys["signing_private"]
        )

        # Step 5: Send offer and signature to Bob
        send_message(
            sock,
            {
                "type": "key_exchange_offer",
                "offer": offer,
                "signature": base64.b64encode(
                    signature
                ).decode("ascii")
            }
        )

        print("Encrypted AES key and signed offer sent to Bob.")

        # Step 6: Receive Bob's key confirmation
        response = receive_message(sock)

        if response.get("type") != "key_confirmation":
            raise ValueError("Expected Bob's key confirmation.")

        nonce_b = base64.b64decode(
            response["nonce_b"],
            validate=True
        )

        received_confirmation = base64.b64decode(
            response["confirmation"],
            validate=True
        )

        expected_confirmation = create_confirmation(
            aes_key,
            "bob-confirm",
            session_id,
            nonce_a,
            nonce_b
        )

        if not hmac.compare_digest(
            received_confirmation,
            expected_confirmation
        ):
            raise ValueError("Bob's key confirmation failed.")

        print("Bob's HMAC key confirmation: SUCCESS")

        # Step 7: Confirm Alice also possesses the key
        alice_confirmation = create_confirmation(
            aes_key,
            "alice-confirm",
            session_id,
            nonce_a,
            nonce_b
        )

        send_message(
            sock,
            {
                "type": "key_confirmation_ack",
                "confirmation": base64.b64encode(
                    alice_confirmation
                ).decode("ascii")
            }
        )

        print("Alice's HMAC key confirmation sent.")

    elif role == "bob":

        # Step 1: Receive Alice's offer
        message = receive_message(sock)

        if message.get("type") != "key_exchange_offer":
            raise ValueError("Expected Alice's key-exchange offer.")

        offer = message.get("offer")
        if not isinstance(offer, dict):
            raise ValueError("Invalid key-exchange offer.")

        if offer.get("type") != "key_exchange_offer":
            raise ValueError("Invalid offer type.")

        # Step 2: Decode and verify Alice's signature
        signature = base64.b64decode(
            message["signature"],
            validate=True
        )

        signature_valid = verify_offer_signature(
            offer,
            signature,
            peer_identity["peer_signing_public"]
        )

        if not signature_valid:
            raise ValueError("Alice's offer signature is invalid.")

        print("Alice's RSA-PSS offer signature: SUCCESS")

        # Step 3: Extract session information
        session_id = offer["session_id"]

        nonce_a = base64.b64decode(
            offer["nonce_a"],
            validate=True
        )

        encrypted_key = base64.b64decode(
            offer["encrypted_key"],
            validate=True
        )

        if len(nonce_a) != 32:
            raise ValueError("Invalid Alice session nonce.")

        # Step 4: Decrypt AES key using Bob's private key
        aes_key = decrypt_session_key(
            encrypted_key,
            identity_keys["encryption_private"]
        )

        print("AES-256 session key successfully decrypted.")

        # Step 5: Generate Bob's nonce
        nonce_b = secrets.token_bytes(32)

        # Step 6: Send Bob's HMAC confirmation
        bob_confirmation = create_confirmation(
            aes_key,
            "bob-confirm",
            session_id,
            nonce_a,
            nonce_b
        )

        send_message(
            sock,
            {
                "type": "key_confirmation",
                "nonce_b": base64.b64encode(
                    nonce_b
                ).decode("ascii"),
                "confirmation": base64.b64encode(
                    bob_confirmation
                ).decode("ascii")
            }
        )

        print("Bob's HMAC key confirmation sent.")

        # Step 7: Receive and verify Alice's confirmation
        response = receive_message(sock)

        if response.get("type") != "key_confirmation_ack":
            raise ValueError("Expected Alice's key confirmation.")

        received_confirmation = base64.b64decode(
            response["confirmation"],
            validate=True
        )

        expected_confirmation = create_confirmation(
            aes_key,
            "alice-confirm",
            session_id,
            nonce_a,
            nonce_b
        )

        if not hmac.compare_digest(
            received_confirmation,
            expected_confirmation
        ):
            raise ValueError("Alice's key confirmation failed.")

        print("Alice's HMAC key confirmation: SUCCESS")

    else:
        raise ValueError("Invalid client role.")

    print("\nKEY ESTABLISHMENT: SUCCESS")
    print("Both clients possess the same AES-256 session key.")
    print("==========================================")

    return {
        "session_id": session_id,
        "aes_key": aes_key
    }
