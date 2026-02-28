import unittest
from lab13 import (
    caesar_encrypt, caesar_decrypt, caesar_break_by_frequency,
    vigenere_encrypt, vigenere_decrypt, clean_letters_only,
    best_key_length, recover_vigenere_key,
    CAESAR_PLAINTEXT, VIGENERE_PLAINTEXT
)

class TestHW13(unittest.TestCase):
    def test_caesar_encrypt_decrypt(self):
        pt = CAESAR_PLAINTEXT
        ct = caesar_encrypt(pt, 3)
        self.assertEqual(caesar_decrypt(ct, 3), pt)

    def test_caesar_break(self):
        pt = CAESAR_PLAINTEXT
        ct = caesar_encrypt(pt, 3)
        shift, rec = caesar_break_by_frequency(ct)
        self.assertEqual(shift, 3)
        self.assertEqual(rec, pt)

    def test_vigenere_encrypt_decrypt(self):
        pt = VIGENERE_PLAINTEXT
        ct = vigenere_encrypt(pt, "KEY")
        self.assertEqual(vigenere_decrypt(ct, "KEY"), pt)

    def test_vigenere_break(self):
        pt = VIGENERE_PLAINTEXT
        ct = vigenere_encrypt(pt, "KEY")
        letters = clean_letters_only(ct)
        k, _ = best_key_length(letters, max_k=12)
        key = recover_vigenere_key(letters, k)
        self.assertEqual(key, "KEY")
        self.assertEqual(vigenere_decrypt(ct, key), pt)

if __name__ == "__main__":
    unittest.main()
