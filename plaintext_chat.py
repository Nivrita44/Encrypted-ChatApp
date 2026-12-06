
import socket
import threading

HOST = "127.0.0.1"
PORT = 5001

def receive_messages(conn):
    while True:
        try:
            message = conn.recv(1024).decode()
            if not message:
                break
            print("\nReceived:", message)
        except:
            break

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen(1)

    print("Alice is waiting for Bob...")
    conn, addr = server.accept()
    print("Bob connected:", addr)

    threading.Thread(
        target=receive_messages,
        args=(conn,),
        daemon=True
    ).start()

    while True:
        message = input("Alice: ")
        conn.sendall(message.encode())

def start_client():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((HOST, PORT))

    threading.Thread(
        target=receive_messages,
        args=(client,),
        daemon=True
    ).start()

    while True:
        message = input("Bob: ")
        client.sendall(message.encode())

if __name__ == "__main__":
    role = input("Enter role (alice/bob): ").lower()

    if role == "alice":
        start_server()
    elif role == "bob":
        start_client()
