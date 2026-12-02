
import json
import struct


# Maximum allowed message size: 1 MB
MAX_MESSAGE_SIZE = 1024 * 1024


def send_message(sock, message):

    # Convert Python dictionary into JSON bytes
    message_bytes = json.dumps(
        message,
        ensure_ascii=False
    ).encode("utf-8")

    # Check message size
    if len(message_bytes) > MAX_MESSAGE_SIZE:
        raise ValueError("Message is too large.")

    # Create a 4-byte length header
    header = struct.pack("!I", len(message_bytes))

    # Send header and message together
    sock.sendall(header + message_bytes)


def receive_exact(sock, size):

    data = bytearray()

    while len(data) < size:

        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed by peer.")

        data.extend(chunk)

    return bytes(data)


def receive_message(sock):

    # Read the 4-byte message length
    header = receive_exact(sock, 4)

    message_length = struct.unpack("!I", header)[0]

    # Validate message length
    if message_length == 0 or message_length > MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message length.")

    # Read the complete message
    message_bytes = receive_exact(sock, message_length)

    # Decode JSON
    message = json.loads(message_bytes.decode("utf-8"))

    if not isinstance(message, dict):
        raise ValueError("Invalid message format.")

    return message
