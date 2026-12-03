
import socket
import threading
import base64

from cryptography.exceptions import InvalidTag

from network.identity_protocol import perform_identity_exchange
from network.key_exchange_protocol import perform_key_exchange
from network.protocol import send_message, receive_message

from crypto.encryption import (
    encrypt_message,
    decrypt_message
)


class ChatClient:

    def __init__(self, identity_keys, host, port=5000):

        self.identity_keys = identity_keys
        self.host = host
        self.port = port
        self.client_socket = None
        self.running = False
        self.peer_identity = None
        self.session = None

    def start(self):

        # Create TCP socket
        self.client_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        print(
            f"Connecting to Alice at {self.host}:{self.port}..."
        )

        try:

            # Connect to Alice's server
            self.client_socket.connect(
                (self.host, self.port)
            )

            print("Successfully connected to Alice!")

            # ==================================
            # PHASE 5: PUBLIC KEY EXCHANGE
            # ==================================

            print("\nStarting identity verification...")

            self.peer_identity = perform_identity_exchange(
                self.client_socket,
                "bob",
                self.identity_keys
            )

            if not self.peer_identity["verified"]:
                raise ValueError(
                    "Alice's identity is not verified."
                )

            print("\nAlice's identity verified successfully!")

            # ==================================
            # PHASE 6: SECURE KEY ESTABLISHMENT
            # ==================================

            print("\nStarting secure key establishment...")

            self.session = perform_key_exchange(
                self.client_socket,
                "bob",
                self.identity_keys,
                self.peer_identity
            )

            # Start chat only after successful key exchange
            self.running = True

            print("\nSecure session established.")
            print("AES-256-GCM encrypted chat is ready.")

            # Start receiving messages in a separate thread
            receiver = threading.Thread(
                target=self.receive_messages,
                daemon=True
            )

            receiver.start()

            # Start sending messages
            self.send_messages()

        except ConnectionRefusedError:

            print(
                "Connection refused. Is Alice's server running?"
            )

        except (
            ValueError,
            ConnectionError,
            OSError,
            InvalidTag,
            KeyError,
            TypeError
        ) as error:

            print(
                f"\nConnection or security error: {error}"
            )

        finally:

            self.stop()

    def receive_messages(self):

        while self.running:

            try:

                message = receive_message(
                    self.client_socket
                )

                # ==================================
                # RECEIVE AES-GCM ENCRYPTED MESSAGE
                # ==================================

                if message.get("type") == "encrypted_chat":

                    # Decode Base64 nonce
                    nonce = base64.b64decode(
                        message["nonce"],
                        validate=True
                    )

                    # Decode Base64 ciphertext
                    ciphertext = base64.b64decode(
                        message["ciphertext"],
                        validate=True
                    )

                    # Decrypt and authenticate message
                    plaintext = decrypt_message(
                        nonce,
                        ciphertext,
                        self.session["aes_key"],
                        self.session["session_id"]
                    )

                    print(f"\nAlice: {plaintext}")

                elif message.get("type") == "close":

                    print("\nAlice disconnected.")
                    self.running = False
                    break

                else:

                    print("\nUnknown message received.")

            except (
                ConnectionError,
                OSError,
                ValueError,
                InvalidTag,
                KeyError,
                TypeError
            ) as error:

                if self.running:
                    print(
                        f"\nMessage authentication or connection failed: {error}"
                    )

                self.running = False
                break

    def send_messages(self):

        print("\nYou can now chat with Alice.")
        print("All messages are encrypted using AES-256-GCM.")
        print("Type /quit to disconnect.\n")

        while self.running:

            try:

                text = input("Bob: ")

                if not self.running:
                    break

                if text.strip() == "":
                    continue

                # ==================================
                # DISCONNECT
                # ==================================

                if text.lower() == "/quit":

                    send_message(
                        self.client_socket,
                        {
                            "type": "close"
                        }
                    )

                    self.running = False
                    break

                # ==================================
                # AES-256-GCM ENCRYPTION
                # ==================================

                nonce, ciphertext = encrypt_message(
                    text,
                    self.session["aes_key"],
                    self.session["session_id"]
                )

                # ==================================
                # SEND ENCRYPTED MESSAGE THROUGH TCP
                # ==================================

                send_message(
                    self.client_socket,
                    {
                        "type": "encrypted_chat",
                        "nonce": base64.b64encode(
                            nonce
                        ).decode("ascii"),
                        "ciphertext": base64.b64encode(
                            ciphertext
                        ).decode("ascii")
                    }
                )

            except (
                ConnectionError,
                OSError,
                ValueError,
                InvalidTag
            ) as error:

                print(
                    f"Unable to send encrypted message: {error}"
                )

                self.running = False
                break

    def stop(self):

        self.running = False

        if self.client_socket:

            try:
                self.client_socket.shutdown(
                    socket.SHUT_RDWR
                )

            except OSError:
                pass

            try:
                self.client_socket.close()

            except OSError:
                pass

            self.client_socket = None

        print("\nBob's chat session ended.")
