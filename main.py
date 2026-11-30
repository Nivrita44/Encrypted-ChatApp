
from copy import deepcopy
from getpass import getpass

from crypto.key_manager import setup_identity
from crypto.identity_exchange import (
    create_public_bundle,
    verify_public_bundle
)


def main():

    print("CSE 722 - Encrypted Chat")
    print("-----------------------")

    password = getpass("Enter private key password: ")

    # Load existing identity
    keys = setup_identity("data", password)

    print("\nIdentity loaded successfully.")

    # Create signed public-key bundle
    print("\nCreating signed public-key bundle...")

    bundle = create_public_bundle(
        keys["signing_private"],
        keys["signing_public"],
        keys["encryption_public"]
    )

    print("Public-key bundle created.")

    # Verify the bundle
    print("\nVerifying public-key bundle...")

    result = verify_public_bundle(bundle)

    print("Signature verification: SUCCESS")

    print("\nReceived signing key fingerprint:")
    print(result["fingerprint"])

    print("\nPublic-key bundle verification completed.")

    # Test whether tampering is detected
    print("\nTesting bundle tampering...")

    modified_bundle = deepcopy(bundle)

    modified_bundle["payload"]["encryption_public_key"] = (
        modified_bundle["payload"]["encryption_public_key"][:-4]
        + "AAAA"
    )

    try:
        verify_public_bundle(modified_bundle)
        print("ERROR: Modified bundle was accepted.")

    except ValueError:
        print("SUCCESS: Modified bundle was rejected.")

    print("\nAll tests completed.")


if __name__ == "__main__":
    main()
