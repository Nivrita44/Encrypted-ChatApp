
from crypto.key_manager import setup_identity
from crypto.fingerprint import display_fingerprint
from getpass import getpass


def main():

    print("CSE 722 - Encrypted Chat")
    print("-----------------------")

    password = getpass("Enter private key password: ")

    keys = setup_identity("data", password)

    print("\nIdentity setup completed!")

    print("\n========== IDENTITY INFORMATION ==========")

    print("\nSigning Key:")
    display_fingerprint(keys["signing_public"])

    print("\nEncryption Key:")
    display_fingerprint(keys["encryption_public"])

    print("\n==========================================")


if __name__ == "__main__":
    main()