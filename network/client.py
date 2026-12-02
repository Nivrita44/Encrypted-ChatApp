
import socket
import threading

from network.protocol import send_message, receive_message


class ChatClient:

    def __init__(self, host, port=5000):

        self.host = host
        self.port = port
        self.client_socket = None
        self.running = False

    def start(self):

        # Create TCP socket
        self.client_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        print(f"Connecting to Alice at {self.host}:{self.port}...")

        try:

            # Connect to Alice's server
            self.client_socket.connect(
                (self.host, self.port)
            )

            print("Successfully connected to Alice!")

            self.running = True

            # Start receiving messages
            receiver = threading.Thread(
                target=self.receive_messages,
                daemon=True
            )

            receiver.start()

            # Start sending messages
            self.send_messages()

        except ConnectionRefusedError:
            print("Connection refused. Is Alice's server running?")

        except OSError as error:
            print(f"Network error: {error}")

        finally:
            self.stop()

    def receive_messages(self):

        while self.running:

            try:
                message = receive_message(self.client_socket)

                if message.get("type") == "chat":
                    print(f"\nAlice: {message.get('text', '')}")

                elif message.get("type") == "close":
                    print("\nAlice disconnected.")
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

        print("\nYou can now chat with Alice.")
        print("Type /quit to disconnect.\n")

        while self.running:

            try:
                text = input("Bob: ")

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

    def stop(self):

        self.running = False

        if self.client_socket:

            try:
                self.client_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            self.client_socket.close()

        print("\nBob's chat session ended.")
