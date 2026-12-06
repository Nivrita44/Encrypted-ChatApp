# Secure Client-to-Client Encrypted Chat Application

A Python-based secure chat application that allows two users (Alice and Bob) to communicate over TCP sockets using cryptographic techniques to protect their messages.

## Project Overview

This project demonstrates secure client-to-client communication using RSA, AES, digital signatures, and message authentication.

Alice acts as the server, while Bob connects as the client. Before exchanging messages, both users verify each other's identities and establish a shared AES session key. All chat messages are then encrypted before transmission.

## Features

- **RSA-2048:** Generates public and private key pairs for signing and encryption.
- **SHA-256 Fingerprints:** Helps users verify each other's identities.
- **RSA-PSS:** Provides digital signatures for public-key bundles and key-exchange offers.
- **RSA-OAEP:** Securely transfers the AES session key.
- **HMAC-SHA256:** Confirms that both clients possess the same session key.
- **AES-256-GCM:** Encrypts chat messages and provides message integrity and authenticity.
- **TCP Communication:** Enables communication between Alice and Bob using Python sockets.
- **Wireshark Analysis:** Allows inspection of network traffic during communication.

## Technologies Used

- Python 3
- TCP Sockets
- Cryptography Library
- Wireshark
- Visual Studio Code

## Project Structure

```text
Encrypted-ChatApp/
│
├── crypto/
│   ├── key_manager.py
│   ├── fingerprint.py
│   ├── identity_exchange.py
│   ├── key_exchange.py
│   └── encryption.py
│
├── network/
│   ├── protocol.py
│   ├── server.py
│   ├── client.py
│   ├── identity_protocol.py
│   └── key_exchange_protocol.py
│
├── tests/
│
├── data/
│   ├── alice/
│   └── bob/
│
├── main.py
├── requirements.txt
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Nivrita44/Encrypted-ChatApp.git
cd Encrypted-ChatApp
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate the virtual environment on Windows:

```bash
.venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

## Running the Application

The application requires two separate terminal sessions.

### 1. Start Alice's Server

Open the first terminal and run:

```bash
python main.py alice
```

Alice will start the server and wait for Bob to connect.

### 2. Start Bob's Client

Open a second terminal, activate the virtual environment, and run:

```bash
python main.py bob --host 127.0.0.1
```

### 3. Establish Secure Communication

After Bob connects:

1. Alice and Bob exchange their public-key bundles.
2. Both clients verify the digital signatures.
3. Users compare their SHA-256 fingerprints through an independent channel.
4. Alice generates and securely transfers the AES-256 session key to Bob.
5. Both clients complete HMAC-based key confirmation.
6. Alice and Bob can exchange encrypted chat messages.

## Security Mechanisms

| Mechanism | Purpose |
|---|---|
| RSA-2048 | Public-key encryption and digital signatures |
| SHA-256 | Identity fingerprint generation |
| RSA-PSS | Digital signature verification |
| RSA-OAEP | Secure AES session-key transport |
| HMAC-SHA256 | Session-key confirmation |
| AES-256-GCM | Message encryption and integrity protection |

Each encrypted message uses a fresh random 12-byte nonce. The nonce and ciphertext are Base64-encoded before being transmitted through the TCP connection.

## Testing and Packet Analysis

Unit tests were performed to check key generation, key exchange, encryption, and decryption operations.

The application was also tested by running Alice and Bob on the same computer using the localhost address (`127.0.0.1`).

Wireshark was used to inspect the network traffic and compare plaintext communication with encrypted communication. The plaintext messages were readable in the TCP Stream, while the encrypted chat messages appeared as ciphertext.

## Limitations

- The application currently uses a command-line interface.
- Testing was performed on localhost rather than two separate physical computers.
- Forward secrecy is not implemented.
- Users must manually verify public-key fingerprints.
- Replay protection is not implemented.

## Future Improvements

- Implement ephemeral Diffie-Hellman or ECDH for forward secrecy.
- Add replay protection.
- Develop a graphical user interface.
- Improve identity verification and session management.
- Test communication across different physical machines.


---

*This project was developed for academic purposes as a practical demonstration of cryptographic techniques used in secure network communication.*
