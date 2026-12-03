# SecureLink
## Authenticated Secure Communication Between Alice and Bob

**Subject:** Cryptography and Network Security  
**PBL Topic:** Simulating Secure Communication Between Alice and Bob

---

## 1. Project Overview

SecureLink is an educational cryptography simulator that demonstrates secure communication between two users, Alice and Bob, over an insecure network.

Alice's plaintext message is protected using AES-256-GCM authenticated encryption before transmission. Bob verifies the authenticity and integrity of the received encrypted data before decrypting it.

The project also demonstrates two security failure scenarios:

- Ciphertext tampering
- Decryption using an incorrect key

If authentication fails, Bob rejects the message instead of displaying potentially modified plaintext.

---

## 2. Objectives

The main objectives of SecureLink are:

- Demonstrate confidentiality using encryption.
- Demonstrate the use of a 256-bit symmetric key.
- Understand authenticated encryption.
- Demonstrate message integrity verification.
- Detect ciphertext modification.
- Demonstrate failure when an incorrect key is used.
- Understand the role of nonce and authentication tag in AES-GCM.
- Compare encryption with authentication.
- Independently verify the implementation using automated tests.

---

## 3. Technology Used

- Python 3
- Tkinter
- Python cryptography library
- AES-256-GCM
- unittest
- Visual Studio Code

---

## 4. Security Algorithm

SecureLink uses:

**AES-256-GCM (Advanced Encryption Standard – Galois/Counter Mode)**

Configuration:

- Key Size: 256 bits / 32 bytes
- Nonce Size: 96 bits / 12 bytes
- Authentication Tag: 128 bits / 16 bytes
- Encryption Type: Symmetric authenticated encryption

AES-GCM provides:

1. Confidentiality
2. Integrity
3. Authentication of encrypted data

---

## 5. System Workflow

Alice
  |
  | Plaintext
  v
AES-256-GCM Encryption
  |
  |-- 256-bit Secret Key
  |-- 96-bit Nonce
  |-- Ciphertext
  |-- Authentication Tag
  |
  v
Insecure Network
  |
  |-- Normal Transmission
  |-- Ciphertext Tampering Simulation
  |-- Wrong-Key Simulation
  |
  v
Bob
  |
  |-- Authentication Verification
  |-- Integrity Verification
  |-- Decryption
  |
  +--> Valid Data -> ACCEPT MESSAGE
  |
  +--> Invalid Data -> REJECT MESSAGE

---

## 6. Installation

Create a virtual environment:

```powershell
python -m venv .venv