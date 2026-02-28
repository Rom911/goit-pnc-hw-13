"""
Lab-based solution for HW #13: Frequency cryptanalysis of Caesar and Vigenere.

Run:
    python lab13.py

All comments are in English (per your preference in code).
"""

from __future__ import annotations

import re
from collections import Counter
from math import gcd

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
A2I = {c: i for i, c in enumerate(ALPHABET)}
I2A = {i: c for i, c in enumerate(ALPHABET)}

# Approx English letter frequencies (for chi-squared scoring)
EN_FREQ = {
    "A": 0.08167, "B": 0.01492, "C": 0.02782, "D": 0.04253, "E": 0.12702,
    "F": 0.02228, "G": 0.02015, "H": 0.06094, "I": 0.06966, "J": 0.00153,
    "K": 0.00772, "L": 0.04025, "M": 0.02406, "N": 0.06749, "O": 0.07507,
    "P": 0.01929, "Q": 0.00095, "R": 0.05987, "S": 0.06327, "T": 0.09056,
    "U": 0.02758, "V": 0.00978, "W": 0.02360, "X": 0.00150, "Y": 0.01974,
    "Z": 0.00074
}


def clean_letters_only(text: str) -> str:
    """Keep only A-Z letters and uppercase them."""
    return re.sub(r"[^A-Za-z]", "", text).upper()


def freq_table(text: str) -> list[tuple[str, int, float]]:
    """Return list of (letter, count, percent) sorted by count desc."""
    letters = clean_letters_only(text)
    n = len(letters)
    c = Counter(letters)
    rows = []
    for ch in ALPHABET:
        cnt = c.get(ch, 0)
        pct = (cnt / n * 100.0) if n else 0.0
        rows.append((ch, cnt, pct))
    rows.sort(key=lambda x: (-x[1], x[0]))
    return rows


def print_freq_table(title: str, text: str, top: int = 10) -> None:
    rows = freq_table(text)
    print(title)
    print("Top letters by frequency:")
    print("  Letter  Count  Percent")
    for ch, cnt, pct in rows[:top]:
        print(f"   {ch:>2}    {cnt:>5}   {pct:>6.2f}%")
    print()


# -------------------------
# Caesar cipher
# -------------------------

def caesar_shift_char(ch: str, shift: int) -> str:
    if ch.upper() not in A2I:
        return ch
    base_lower = ch.islower()
    idx = (A2I[ch.upper()] + shift) % 26
    out = I2A[idx]
    return out.lower() if base_lower else out


def caesar_encrypt(text: str, shift: int) -> str:
    return "".join(caesar_shift_char(ch, shift) for ch in text)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def chi_squared_score(text_letters_only: str) -> float:
    """Lower is better (closer to English frequency distribution)."""
    n = len(text_letters_only)
    if n == 0:
        return 1e18
    c = Counter(text_letters_only)
    score = 0.0
    for ch in ALPHABET:
        observed = c.get(ch, 0)
        expected = EN_FREQ[ch] * n
        score += ((observed - expected) ** 2) / (expected + 1e-12)
    return score


def caesar_break_by_frequency(ciphertext: str) -> tuple[int, str]:
    """
    Break Caesar by trying all 26 shifts and picking the best chi-squared score.
    Returns (best_shift, plaintext).
    """
    best_shift = 0
    best_score = 1e18
    best_plain = ""
    for shift in range(26):
        plain = caesar_decrypt(ciphertext, shift)
        letters = clean_letters_only(plain)
        score = chi_squared_score(letters)
        if score < best_score:
            best_score = score
            best_shift = shift
            best_plain = plain
    return best_shift, best_plain


# -------------------------
# Vigenere cipher
# -------------------------

def vigenere_encrypt(text: str, key: str) -> str:
    key = clean_letters_only(key)
    if not key:
        raise ValueError("Key must contain at least one letter.")
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in A2I:
            shift = A2I[key[ki % len(key)]]
            out.append(caesar_shift_char(ch, shift))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_decrypt(text: str, key: str) -> str:
    key = clean_letters_only(key)
    if not key:
        raise ValueError("Key must contain at least one letter.")
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in A2I:
            shift = A2I[key[ki % len(key)]]
            out.append(caesar_shift_char(ch, -shift))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def ioc(letters: str) -> float:
    """Index of coincidence for letters-only text."""
    n = len(letters)
    if n < 2:
        return 0.0
    c = Counter(letters)
    num = sum(v * (v - 1) for v in c.values())
    den = n * (n - 1)
    return num / den


def split_into_segments(cipher_letters_only: str, k: int) -> list[str]:
    """Segment i contains letters at positions i, i+k, i+2k, ..."""
    segs = [""] * k
    for i, ch in enumerate(cipher_letters_only):
        segs[i % k] += ch
    return segs


def kasiski_candidates(cipher_letters_only: str, ngram_len: int = 3, top: int = 8) -> list[int]:
    """Basic Kasiski examination: repeated n-grams -> distances -> gcd candidates."""
    positions: dict[str, list[int]] = {}
    for i in range(len(cipher_letters_only) - ngram_len + 1):
        ng = cipher_letters_only[i:i + ngram_len]
        positions.setdefault(ng, []).append(i)

    distances = []
    for pos_list in positions.values():
        if len(pos_list) >= 2:
            for a, b in zip(pos_list, pos_list[1:]):
                distances.append(b - a)

    if not distances:
        return []

    gcd_counts = Counter()
    for i in range(len(distances)):
        for j in range(i + 1, len(distances)):
            g = gcd(distances[i], distances[j])
            if g > 1:
                gcd_counts[g] += 1

    return [k for k, _ in gcd_counts.most_common(top)]


def avg_ioc_for_k(cipher_letters_only: str, k: int) -> float:
    segs = split_into_segments(cipher_letters_only, k)
    return sum(ioc(seg) for seg in segs) / k


def best_key_length(cipher_letters_only: str, max_k: int = 12) -> tuple[int, list[tuple[int, float]]]:
    """Pick key length by highest avg IoC of segments."""
    scores = []
    for k in range(1, max_k + 1):
        scores.append((k, avg_ioc_for_k(cipher_letters_only, k)))
    scores_sorted = sorted(scores, key=lambda x: x[1], reverse=True)
    return scores_sorted[0][0], scores_sorted


def caesar_best_shift_for_segment(seg: str) -> int:
    """Treat segment as Caesar-ciphered letters and find best shift via chi-squared."""
    best_shift = 0
    best_score = 1e18
    for shift in range(26):
        dec = caesar_decrypt(seg, shift)
        score = chi_squared_score(dec)
        if score < best_score:
            best_score = score
            best_shift = shift
    return best_shift


def recover_vigenere_key(cipher_letters_only: str, k: int) -> str:
    """Recover key of length k by solving each segment as Caesar."""
    segs = split_into_segments(cipher_letters_only, k)
    key_chars = []
    for seg in segs:
        shift = caesar_best_shift_for_segment(seg)
        key_chars.append(I2A[shift])  # shift corresponds to key letter
    return "".join(key_chars)


# -------------------------
# Demo texts (≈100–200 chars)
# -------------------------

CAESAR_PLAINTEXT = (
    "The quick brown fox jumps over the lazy dog. "
    "This short line is great for simple cryptography."
)

VIGENERE_PLAINTEXT = (
    "Lorem Ipsum is simply dummy text of the printing and typesetting industry. Lorem Ipsum has been the industry's standard dummy text ever since the 1500s, when an unknown printer took a galley of type and scrambled it to make a type specimen book."
)


def task1_caesar() -> None:
    print("=" * 70)
    print("TASK 1 — CAESAR (shift=3) + frequency analysis + break")
    print("=" * 70)

    shift = 3
    pt = CAESAR_PLAINTEXT
    ct = caesar_encrypt(pt, shift)

    print("Step 1) Plaintext (original):")
    print(pt)
    print("\nStep 1) Ciphertext (encrypted, shift=3):")
    print(ct)
    print()

    print_freq_table("Step 2) Frequency table for ciphertext:", ct, top=10)

    print("Step 3) Breaking Caesar using frequency comparison (chi-squared over 26 shifts)...")
    found_shift, recovered = caesar_break_by_frequency(ct)
    print(f"Recovered shift: {found_shift}")
    print("Recovered plaintext:")
    print(recovered)
    print(f"\nRecovered equals original: {recovered == pt}")
    print()


def task2_vigenere() -> None:
    print("=" * 70)
    print('TASK 2 — VIGENERE (key="KEY") + Kasiski/IoC + segment frequency + recover key')
    print("=" * 70)

    key = "KEY"
    pt = VIGENERE_PLAINTEXT
    ct = vigenere_encrypt(pt, key)

    print("Step 1) Plaintext (original):")
    print(pt)
    print('\nStep 1) Ciphertext (encrypted, key="KEY"):')
    print(ct)
    print()

    print_freq_table("Step 2) Frequency table for ciphertext:", ct, top=10)

    cipher_letters = clean_letters_only(ct)

    print("Step 3) Kasiski examination candidates (3-grams):")
    kas = kasiski_candidates(cipher_letters, ngram_len=3, top=8)
    print(kas if kas else "[no strong repeats found]")
    print()

    print("Step 3) Friedman/IoC (avg IoC of segments) for key lengths 1..12:")
    best_k, scores = best_key_length(cipher_letters, max_k=12)
    for k, val in scores:
        print(f"  k={k:2d} avgIoC={val:.5f}")
    print(f"\nChosen key length (best avg IoC): {best_k}\n")

    print("Step 2/3) Segment frequency analysis (Top-5 letters per segment):")
    segs = split_into_segments(cipher_letters, best_k)
    for i, seg in enumerate(segs):
        rows = freq_table(seg)
        top5 = ", ".join([f"{ch}:{cnt}" for ch, cnt, _ in rows[:5]])
        print(f"  Segment {i+1}: len={len(seg)} top5={top5}")
    print()

    recovered_key = recover_vigenere_key(cipher_letters, best_k)
    print(f"Step 4) Recovered key: {recovered_key}")

    recovered_pt = vigenere_decrypt(ct, recovered_key)
    print("Recovered plaintext:")
    print(recovered_pt)
    print(f"\nRecovered equals original: {recovered_pt == pt}")
    print()


def main() -> None:
    task1_caesar()
    task2_vigenere()


if __name__ == "__main__":
    main()
