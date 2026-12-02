
import re
import hmac

from crypto.identity_exchange import (
    create_public_bundle,
    verify_public_bundle
)

from crypto.fingerprint import (
    calculate_fingerprint,
    format_fingerprint
)

from network.protocol import (
    send_message,
    receive_message
)


def normalize_fingerprint(fingerprint):

    # Remove spaces and colons
    return re.sub(
        r"[\s:]",
        "",
        fingerprint
    ).upper()


def perform_identity_exchange(sock, role, identity_keys):

    print("\n========== IDENTITY EXCHANGE ==========")

    # Calculate our own signing fingerprint
    local_fingerprint = calculate_fingerprint(
        identity_keys["signing_public"]
    )

    print("\nYour identity fingerprint:")
    print(format_fingerprint(local_fingerprint))

    # Create our signed public-key bundle
    local_bundle = create_public_bundle(
        identity_keys["signing_private"],
        identity_keys["signing_public"],
        identity_keys["encryption_public"]
    )

    # Alice sends first; Bob receives first
    if role == "alice":

        print("\nSending Alice's public-key bundle...")

        send_message(
            sock,
            {
                "type": "identity_bundle",
                "bundle": local_bundle
            }
        )

        print("Alice's public-key bundle sent.")

        print("\nWaiting for Bob's public-key bundle...")

        received_message = receive_message(sock)

    elif role == "bob":

        print("\nWaiting for Alice's public-key bundle...")

        received_message = receive_message(sock)

    else:

        raise ValueError("Invalid client role.")

    # Validate message type
    if received_message.get("type") != "identity_bundle":
        raise ValueError("Expected an identity bundle.")

    peer_bundle = received_message.get("bundle")

    if not isinstance(peer_bundle, dict):
        raise ValueError("Invalid public-key bundle.")

    # Verify received public-key bundle
    print("\nVerifying peer's digital signature...")

    peer_identity = verify_public_bundle(peer_bundle)

    if not peer_identity["valid"]:
        raise ValueError("Peer signature verification failed.")

    print("RSA-PSS signature verification: SUCCESS")

    peer_fingerprint = peer_identity["fingerprint"]

    print("\nPeer's signing fingerprint:")
    print(format_fingerprint(peer_fingerprint))

    # Bob sends his bundle after verifying Alice's bundle
    if role == "bob":

        print("\nSending Bob's public-key bundle...")

        send_message(
            sock,
            {
                "type": "identity_bundle",
                "bundle": local_bundle
            }
        )

        print("Bob's public-key bundle sent.")

    # Out-of-band fingerprint verification
    print("\n========== FINGERPRINT VERIFICATION ==========")

    print("\nCompare the peer's fingerprint with the fingerprint")
    print("obtained independently from the other user.")

    expected_fingerprint = input(
        "\nEnter the independently verified peer fingerprint: "
    )

    expected_fingerprint = normalize_fingerprint(
        expected_fingerprint
    )

    received_fingerprint = normalize_fingerprint(
        peer_fingerprint
    )

    # Validate fingerprint format
    if not re.fullmatch(r"[0-9A-F]{64}", expected_fingerprint):
        raise ValueError("Invalid fingerprint format.")

    # Compare independently obtained fingerprint
    if not hmac.compare_digest(
        expected_fingerprint,
        received_fingerprint
    ):

        print("\nFINGERPRINT VERIFICATION: FAILED")

        raise ValueError(
            "Peer identity could not be verified."
        )

    print("\nFINGERPRINT VERIFICATION: SUCCESS")

    print("\nPeer identity successfully verified.")

    print("\n==============================================")

    return {
        "peer_signing_public": peer_identity["signing_public_key"],
        "peer_encryption_public": peer_identity["encryption_public_key"],
        "peer_fingerprint": peer_fingerprint,
        "verified": True
    }
