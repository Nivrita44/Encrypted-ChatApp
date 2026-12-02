
import argparse

from getpass import getpass

from crypto.key_manager import setup_identity
from network.server import ChatServer
from network.client import ChatClient


def main():

    parser = argparse.ArgumentParser(
        description="CSE 722 Encrypted Chat"
    )

    parser.add_argument(
        "role",
        choices=["alice", "bob"],
        help="Choose Alice (server) or Bob (client)"
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Alice's IP address"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="TCP port number"
    )

    args = parser.parse_args()

    print("\nCSE 722 - Encrypted Chat")
    print("-----------------------")

    print(f"Starting application as: {args.role.upper()}")

    # Each client must have a separate identity directory
    password = getpass("Enter private key password: ")

    identity_path = f"data/{args.role}"

    identity_keys = setup_identity(identity_path, password)

    print("\nIdentity loaded successfully.")

    if args.role == "alice":

        chat_server = ChatServer(
            identity_keys=identity_keys,
            host="127.0.0.1",
            port=args.port
        )

        chat_server.start()

    else:

        chat_client = ChatClient(
            identity_keys=identity_keys,
            host=args.host,
            port=args.port
        )

        chat_client.start()


if __name__ == "__main__":
    main()
