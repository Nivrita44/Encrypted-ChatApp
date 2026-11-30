
from crypto.key_manager import setup_identity

from getpass import getpass


def main():

    print("CSE 722 - Encrypted Chat")
    print("-----------------------")

    password = getpass("Enter private key password: ")

    keys = setup_identity("data", password)

    print("\nIdentity setup completed!")

    print("Signing private key:", type(keys["signing_private"]).__name__)
    print("Signing public key:", type(keys["signing_public"]).__name__)

    print("Encryption private key:", type(keys["encryption_private"]).__name__)
    print("Encryption public key:", type(keys["encryption_public"]).__name__)


if __name__ == "__main__":
    main()
