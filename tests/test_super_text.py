"""Lightweight, isolated regression checks for the educational text crypto module."""
import unittest

from crypto_core.super_text import CryptoError, decrypt, encrypt, vigenere


class SuperTextTests(unittest.TestCase):
    def test_vigenere_round_trip(self):
        plaintext = "Hello, Dunia! 123"
        secret = vigenere(plaintext, "KUNCI")
        self.assertEqual(vigenere(secret, "KUNCI", decrypt=True), plaintext)

    def test_aes_super_encryption_round_trip(self):
        message = "Contoh dokumen sintetik, bukan data pribadi."
        package = encrypt(message, "KUNCI", "contoh-password-123")["package"]
        self.assertTrue(package.startswith("AIJ2."))
        result = decrypt(package, "KUNCI", "contoh-password-123")
        self.assertEqual(result["plaintext"], message)
        self.assertTrue(result["aes_authenticated"])

    def test_wrong_aes_password_rejected(self):
        package = encrypt("Dummy", "KUNCI", "contoh-password-123")["package"]
        with self.assertRaises(CryptoError):
            decrypt(package, "KUNCI", "password-yang-salah")

    def test_invalid_vigenere_key_rejected(self):
        with self.assertRaises(CryptoError):
            vigenere("Contoh", "KUNCI123")


if __name__ == "__main__":
    unittest.main()
