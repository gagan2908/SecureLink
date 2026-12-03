"""
SecureLink - Automated Security Tests
Subject: Cryptography and Network Security

Tests:
1. AES-256 key generation
2. Successful encryption/decryption
3. Ciphertext modification detection
4. Wrong-key rejection
5. Different ciphertext for repeated encryption
6. Empty message handling
7. Unicode message handling
"""

import sys
import os
import unittest

# Allow tests to import files from the src directory
sys.path.insert(
    0,
    os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "src")
    )
)

from crypto_engine import SecureLinkCrypto


class TestSecureLinkCrypto(unittest.TestCase):

    def setUp(self):
        """Create a fresh cryptographic key before each test."""
        self.crypto = SecureLinkCrypto()
        self.key = self.crypto.generate_key()

    def test_01_aes_256_key_size(self):
        """AES-256 key must contain exactly 32 bytes / 256 bits."""
        self.assertEqual(len(self.key), 32)
        self.assertEqual(len(self.key) * 8, 256)

    def test_02_encrypt_decrypt(self):
        """Bob should recover Alice's original message."""
        message = "Hello Bob! Secure communication test."

        nonce, encrypted = self.crypto.encrypt(
            message,
            self.key
        )

        decrypted = self.crypto.decrypt(
            nonce,
            encrypted,
            self.key
        )

        self.assertEqual(decrypted, message)
        self.assertNotEqual(encrypted, message.encode("utf-8"))

    def test_03_tampered_ciphertext_rejected(self):
        """Changing encrypted data must cause authentication failure."""
        message = "Confidential information"

        nonce, encrypted = self.crypto.encrypt(
            message,
            self.key
        )

        tampered = self.crypto.tamper(encrypted)

        self.assertNotEqual(encrypted, tampered)

        with self.assertRaises(ValueError):
            self.crypto.decrypt(
                nonce,
                tampered,
                self.key
            )

    def test_04_wrong_key_rejected(self):
        """Ciphertext must not decrypt with another AES key."""
        message = "Only Bob should read this."

        nonce, encrypted = self.crypto.encrypt(
            message,
            self.key
        )

        wrong_key = self.crypto.generate_key()

        with self.assertRaises(ValueError):
            self.crypto.decrypt(
                nonce,
                encrypted,
                wrong_key
            )

    def test_05_fresh_nonce_changes_ciphertext(self):
        """
        Encrypting the same message twice should produce different
        ciphertext because a fresh random nonce is generated.
        """
        message = "Same message"

        nonce1, encrypted1 = self.crypto.encrypt(
            message,
            self.key
        )

        nonce2, encrypted2 = self.crypto.encrypt(
            message,
            self.key
        )

        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(encrypted1, encrypted2)

    def test_06_empty_message(self):
        """AES-GCM should securely handle an empty message."""
        message = ""

        nonce, encrypted = self.crypto.encrypt(
            message,
            self.key
        )

        decrypted = self.crypto.decrypt(
            nonce,
            encrypted,
            self.key
        )

        self.assertEqual(decrypted, message)

    def test_07_unicode_message(self):
        """UTF-8 messages should encrypt and decrypt correctly."""
        message = "SecureLink: Hello Bob! 123"

        nonce, encrypted = self.crypto.encrypt(
            message,
            self.key
        )

        decrypted = self.crypto.decrypt(
            nonce,
            encrypted,
            self.key
        )

        self.assertEqual(decrypted, message)


if __name__ == "__main__":
    unittest.main(verbosity=2)