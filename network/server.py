
import socket
import threading
from network.identity_protocol import perform_identity_exchange
from network.protocol import send_message, receive_message
from network.key_exchange_protocol import perform_key_exchange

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

        # Create TCP socket
        self.server_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        # Allow quick restart after closing
        self.server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        # Bind server to IP and port
        self.server_socket.bind(
            (self.host, self.port)
        )

        # Listen for one client
        self.server_socket.listen(1)

        print(f"\nAlice is listening on {self.host}:{self.port}")
        print("Waiting for Bob to connect...")

        # Accept incoming connection
        self.client_socket, address = self.server_socket.accept()

        print(f"\nBob connected from: {address}")
        # Exchange and verify public identities
        try:

            self.peer_identity = perform_identity_exchange(
               self.client_socket,
               "alice",
               self.identity_keys
          )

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

        except (ValueError, ConnectionError, OSError) as error:

           print(f"\nSecure key establishment failed: {error}")
           self.stop()
           return

# Start chat only after key establishment
        self.running = True

# Start receiving messages in a separate thread
        # Start receiving messages in a separate thread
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
                message = receive_message(self.client_socket)

                if message.get("type") == "chat":
                    print(f"\nBob: {message.get('text', '')}")

                elif message.get("type") == "close":
                    print("\nBob disconnected.")
                    self.running = False
                    break

                else:
                    print("\nUnknown message received.")

            except (ConnectionError, OSError, ValueError) as error:

                if self.running:
                    print(f"\nConnection error: {error}")

                self.running = False
                break

    def send_messages(self):

        print("\nYou can now chat with Bob.")
        print("Type /quit to disconnect.\n")

        while self.running:

            try:
                text = input("Alice: ")

                if not self.running:
                    break

                if text.strip() == "":
                    continue

                if text.lower() == "/quit":
                    send_message(
                        self.client_socket,
                        {"type": "close"}
                    )
                    self.running = False
                    break

                send_message(
                    self.client_socket,
                    {
                        "type": "chat",
                        "text": text
                    }
                )

            except (ConnectionError, OSError, ValueError):
                print("Unable to send message.")
                self.running = False
                break

        self.stop()

    def stop(self):

        self.running = False

        if self.client_socket:
            try:
                self.client_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            self.client_socket.close()

        if self.server_socket:
            self.server_socket.close()

        print("\nAlice's chat session ended.")
