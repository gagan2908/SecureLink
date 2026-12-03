"""
SecureLink - Cryptographic Engine
---------------------------------
Demonstrates authenticated secure communication using AES-256-GCM.

Educational PBL Project
Subject: Cryptography and Network Security
"""

import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


class SecureLinkCrypto:
    """Handles AES-256-GCM encryption and authenticated decryption."""

    KEY_SIZE = 256
    NONCE_SIZE = 12  # 96-bit nonce recommended for GCM

    @staticmethod
    def generate_key():
        """Generate a cryptographically secure 256-bit AES key."""
        return AESGCM.generate_key(bit_length=SecureLinkCrypto.KEY_SIZE)

    @staticmethod
    def generate_nonce():
        """Generate a fresh 96-bit nonce."""
        return os.urandom(SecureLinkCrypto.NONCE_SIZE)

    @staticmethod
    def encrypt(message, key):
        """
        Encrypt a UTF-8 message using AES-256-GCM.

        Returns:
            nonce
            ciphertext_and_tag
        """
        if not isinstance(message, str):
            raise TypeError("Message must be a string.")

        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte (256-bit) key.")

        aesgcm = AESGCM(key)
        nonce = SecureLinkCrypto.generate_nonce()

        plaintext = message.encode("utf-8")

        # cryptography's AESGCM.encrypt() returns:
        # ciphertext || 16-byte authentication tag
        ciphertext_and_tag = aesgcm.encrypt(
            nonce,
            plaintext,
            None
        )

        return nonce, ciphertext_and_tag

    @staticmethod
    def decrypt(nonce, ciphertext_and_tag, key):
        """
        Authenticate and decrypt AES-GCM protected data.

        InvalidTag is raised if:
        - ciphertext was modified
        - authentication tag was modified
        - incorrect key is used
        - protected data fails authentication
        """
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte (256-bit) key.")

        aesgcm = AESGCM(key)

        try:
            plaintext = aesgcm.decrypt(
                nonce,
                ciphertext_and_tag,
                None
            )

            return plaintext.decode("utf-8")

        except InvalidTag as exc:
            raise ValueError(
                "Authentication failed: wrong key or data was modified."
            ) from exc

    @staticmethod
    def tamper(ciphertext_and_tag):
        """Simulate an attacker modifying one byte of transmitted data."""
        if not ciphertext_and_tag:
            raise ValueError("No ciphertext available to modify.")

        modified = bytearray(ciphertext_and_tag)

        # Flip one bit in the first ciphertext byte.
        modified[0] ^= 0x01

        return bytes(modified)

    @staticmethod
    def to_base64(data):
        """Convert binary data into display-friendly Base64."""
        return base64.b64encode(data).decode("ascii")


if __name__ == "__main__":

    print("=" * 60)
    print(" SECURELINK - AES-256-GCM TEST")
    print("=" * 60)

    crypto = SecureLinkCrypto()

    # ---------------------------------------------------------
    # Generate AES-256 key
    # ---------------------------------------------------------

    key = crypto.generate_key()

    print("\n[1] AES KEY GENERATED")
    print(f"Key Size : {len(key) * 8} bits")
    print(f"Key      : {crypto.to_base64(key)}")

    # ---------------------------------------------------------
    # Alice creates a message
    # ---------------------------------------------------------

    message = "Hello Bob! This is a confidential message."

    print("\n[2] ALICE'S ORIGINAL MESSAGE")
    print(message)

    # ---------------------------------------------------------
    # Encryption
    # ---------------------------------------------------------

    nonce, encrypted = crypto.encrypt(message, key)

    print("\n[3] AES-256-GCM ENCRYPTION")
    print(f"Nonce      : {crypto.to_base64(nonce)}")
    print(f"Ciphertext : {crypto.to_base64(encrypted)}")

    # ---------------------------------------------------------
    # Correct decryption
    # ---------------------------------------------------------

    print("\n[4] BOB - AUTHENTICATION + DECRYPTION")

    decrypted = crypto.decrypt(nonce, encrypted, key)

    print("Authentication : SUCCESS")
    print("Integrity      : VERIFIED")
    print(f"Message        : {decrypted}")

    # ---------------------------------------------------------
    # Attack simulation
    # ---------------------------------------------------------

    print("\n[5] ATTACKER MODIFIES CIPHERTEXT")

    tampered = crypto.tamper(encrypted)

    print(f"Modified Data : {crypto.to_base64(tampered)}")

    print("\n[6] BOB TRIES TO VERIFY TAMPERED DATA")

    try:
        crypto.decrypt(nonce, tampered, key)

        print("WARNING: Tampered message accepted.")

    except ValueError as error:
        print("SECURITY ALERT!")
        print(error)
        print("Tampering successfully detected.")

    # ---------------------------------------------------------
    # Wrong-key simulation
    # ---------------------------------------------------------

    print("\n[7] WRONG KEY TEST")

    wrong_key = crypto.generate_key()

    try:
        crypto.decrypt(nonce, encrypted, wrong_key)

        print("WARNING: Wrong key accepted.")

    except ValueError as error:
        print("ACCESS DENIED!")
        print(error)

    print("\n" + "=" * 60)
    print(" SECURELINK TEST COMPLETED")
    print("=" * 60)