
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


class ChatServer:

    def __init__(self, identity_keys, host="127.0.0.1", port=5000):

        self.identity_keys = identity_keys
        self.host = host
        self.port = port

        self.server_socket = None
        self.client_socket = None

        self.running = False
        self.peer_identity = None
        self.session = None

    def start(self):

        # ==================================
        # CREATE TCP SERVER
        # ==================================

        self.server_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        self.server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        self.server_socket.bind(
            (self.host, self.port)
        )

        self.server_socket.listen(1)

        print(
            f"\nAlice is listening on {self.host}:{self.port}"
        )

        print("Waiting for Bob to connect...")

        # Accept Bob's connection
        self.client_socket, address = self.server_socket.accept()

        print(f"\nBob connected from: {address}")

        # ==================================
        # PHASE 5: IDENTITY EXCHANGE
        # ==================================

        try:

            self.peer_identity = perform_identity_exchange(
                self.client_socket,
                "alice",
                self.identity_keys
            )

            if not self.peer_identity["verified"]:
                raise ValueError("Bob's identity is not verified.")

        except (ValueError, ConnectionError, OSError) as error:

            print(f"\nIdentity verification failed: {error}")

            self.stop()
            return

        # ==================================
        # PHASE 6: SECURE KEY ESTABLISHMENT
        # ==================================

        try:

            self.session = perform_key_exchange(
                self.client_socket,
                "alice",
                self.identity_keys,
                self.peer_identity
            )

        except (
            ValueError,
            ConnectionError,
            OSError,
            InvalidTag,
            KeyError,
            TypeError
        ) as error:

            print(f"\nSecure key establishment failed: {error}")

            self.stop()
            return

        # ==================================
        # START ENCRYPTED CHAT
        # ==================================

        self.running = True

        print("\nSecure session established.")
        print("AES-256-GCM encrypted chat is ready.")

        # Start receiving messages in another thread
        receiver = threading.Thread(
            target=self.receive_messages,
            daemon=True
        )

        receiver.start()

        # Start sending messages
        self.send_messages()

    def receive_messages(self):

        while self.running:

            try:

                message = receive_message(
                    self.client_socket
                )

                # ==================================
                # RECEIVE ENCRYPTED MESSAGE
                # ==================================

                if message.get("type") == "encrypted_chat":

                    nonce = base64.b64decode(
                        message["nonce"],
                        validate=True
                    )

                    ciphertext = base64.b64decode(
                        message["ciphertext"],
                        validate=True
                    )

                    plaintext = decrypt_message(
                        nonce,
                        ciphertext,
                        self.session["aes_key"],
                        self.session["session_id"]
                    )

                    print(f"\nBob: {plaintext}")

                # ==================================
                # HANDLE DISCONNECTION
                # ==================================

                elif message.get("type") == "close":

                    print("\nBob disconnected.")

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

        print("\nYou can now chat with Bob.")
        print("All messages are encrypted using AES-256-GCM.")
        print("Type /quit to disconnect.\n")

        while self.running:

            try:

                text = input("Alice: ")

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
                # SEND ENCRYPTED MESSAGE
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
                    f"\nUnable to send encrypted message: {error}"
                )

                self.running = False
                break

        self.stop()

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

        if self.server_socket:

            try:
                self.server_socket.close()

            except OSError:
                pass

            self.server_socket = None

        print("\nAlice's chat session ended.")
