# Diffie-Hellman Secure TCP Messaging (Java Swing)

A desktop client-server chat application built in Java that merges **TCP Socket Programming** with the **Diffie-Hellman (DH) Key Exchange** protocol and **AES-128** symmetric encryption, wrapped in a **Java Swing** graphical user interface.

---

## Overview

In standard TCP socket communication, messages travel across the network in plaintext. On the other hand, the Diffie-Hellman algorithm cannot encrypt arbitrary messages on its own—it is designed to securely establish a shared secret over an insecure channel.

This project bridges both concepts in three phases:
1. **Diffie-Hellman Handshake:** Immediately after the TCP connection is established, the client and server exchange public parameters ($q, a$) and public keys ($Y_A, Y_B$) to independently compute the exact same shared secret key $K$ without ever sending $K$ over the network.
2. **AES-128 Key Derivation:** Both sides hash the shared secret $K$ using **SHA-256** and take the first 16 bytes to produce a valid 128-bit AES session key.
3. **Encrypted TCP Messaging:** Every chat message is encrypted using `AES/CBC/PKCS5Padding` with a fresh random 16-byte Initialization Vector (IV) and Base64-encoded into a single line so it transmits safely over TCP streams.

---

## Project Structure

Place all three Java source files in the same directory:

| File | Description |
| :--- | :--- |
| `CryptoUtil.java` | Shared cryptographic helper that derives the 128-bit AES key from the DH `BigInteger` secret and handles AES-CBC encryption/decryption with Base64 encoding. |
| `SecureServerGUI.java` | Java Swing server application. Allows choosing a listening port (1024–65535), accepts a client connection, completes the DH handshake, and displays both raw wire ciphertext and decrypted messages. |
| `SecureClientGUI.java` | Java Swing client application. Allows configuring the server host/IP, port, and DH key length (`64`, `512`, `1024`, or `2048` bits), initiates the DH handshake, and enables two-way encrypted chat. |

---

## Prerequisites

- **Java Development Kit (JDK) 8 or higher** installed and added to your system `PATH`.
- Verify your installation by running:
  ```bash
  java -version
  javac -version
  ```

---

## How to Compile and Run

### Step 1: Compile the Source Files
Open a terminal or command prompt in the folder containing the `.java` files and run:

```bash
javac CryptoUtil.java SecureServerGUI.java SecureClientGUI.java
```

If compilation succeeds with no errors, `.class` files will be generated in the same directory.

### Step 2: Start the Server
In your first terminal, launch the Server GUI:

```bash
java SecureServerGUI
```

1. Enter your desired port number in the **Port** field (default is `1234`, valid range `1024`–`65535`).
2. Click **Start Server**.
3. The status label will turn blue: `Status: Listening on port 1234...`.

### Step 3: Start the Client
Open a **second** terminal in the same folder and launch the Client GUI:

```bash
java SecureClientGUI
```

1. **Host:** Leave as `127.0.0.1` if running on the same computer (or enter the server's LAN IP address if running across two machines).
2. **Port:** Enter the exact same port number used by the server (e.g., `1234`).
3. **DH Bits:** Choose the Diffie-Hellman prime bit length (`1024` is selected by default; choose `64` for instant generation during quick testing).
4. Click **Connect**.

### Step 4: Verify & Chat
- Both windows will print the **exact same Shared Secret Key $K$**.
- Both status indicators will turn green: `Status: Connected & Encrypted (AES-128)`.
- Type a message in either window and press **Enter** (or click **Send Encrypted**).
- The log displays both `[WIRE - Ciphertext]` (the Base64 encrypted text sent over TCP) and the readable decrypted message.
- To disconnect cleanly, type `close` in the Client window and send it.

---

## Key Features

- **GUI-Configurable Parameters:** Change the server port, client host/IP, and Diffie-Hellman bit length directly from the interface without editing code.
- **Input Validation & Control Locking:** Validates port ranges (`1024–65535`) and locks connection settings while a session is active.
- **Responsive Swing Threading:** All blocking network calls and DH key generation run on background threads, with UI updates safely dispatched via `SwingUtilities.invokeLater`.
- **Wire-Level Visibility:** Logs both the Base64 ciphertext and plaintext so you can verify that encryption is active on every message.

---

## Troubleshooting

- **`Address already in use` error:** Another program (or a previous instance of the server) is using that port. Close the old server window or pick a different port between `1024` and `65535`.
- **`Connection refused` error:** Make sure `SecureServerGUI` is started and actively listening *before* clicking **Connect** in `SecureClientGUI`, and verify that both windows use the exact same port number.
- **Slow connection on `2048` bits:** Generating a 2048-bit probable prime can take a few seconds depending on your CPU. Use `1024` or `64` bits for faster testing.