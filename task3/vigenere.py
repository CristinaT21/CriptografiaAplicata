"""
Task 3: Vigenere Cipher (Encryption & Decryption) and Kasiski's Test
"""

from math import gcd
from functools import reduce
from collections import defaultdict


# ── Vigenere Cipher ──────────────────────────────────────────────────────────

def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Encrypt plaintext using the Vigenere cipher.

    Only alphabetic characters are encrypted; others are passed through unchanged.
    The key is applied only to alphabetic characters (non-alpha chars don't advance
    the key index).
    """
    key = key.upper()
    result = []
    key_index = 0

    for ch in plaintext:
        if ch.isalpha():
            shift = ord(key[key_index % len(key)]) - ord('A')
            base = ord('A') if ch.isupper() else ord('a')
            encrypted = chr((ord(ch) - base + shift) % 26 + base)
            result.append(encrypted)
            key_index += 1
        else:
            result.append(ch)

    return ''.join(result)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt ciphertext using the Vigenere cipher.

    Reverses the encryption by subtracting the key shifts.
    """
    key = key.upper()
    result = []
    key_index = 0

    for ch in ciphertext:
        if ch.isalpha():
            shift = ord(key[key_index % len(key)]) - ord('A')
            base = ord('A') if ch.isupper() else ord('a')
            decrypted = chr((ord(ch) - base - shift) % 26 + base)
            result.append(decrypted)
            key_index += 1
        else:
            result.append(ch)

    return ''.join(result)


# ── Kasiski's Test ───────────────────────────────────────────────────────────

def find_repeated_sequences(ciphertext: str, seq_len: int = 3) -> dict[str, list[int]]:
    """Find all repeated sequences of length `seq_len` in the ciphertext.

    Returns a dict mapping each repeated sequence to its list of starting positions.
    Only alphabetic characters are considered (stripped and uppercased).
    """
    # Strip non-alpha and uppercase
    text = ''.join(ch for ch in ciphertext.upper() if ch.isalpha())

    sequences = defaultdict(list)
    for i in range(len(text) - seq_len + 1):
        seq = text[i:i + seq_len]
        sequences[seq].append(i)

    # Keep only sequences that appear more than once
    return {seq: positions for seq, positions in sequences.items() if len(positions) > 1}


def compute_distances(positions: list[int]) -> list[int]:
    """Compute all pairwise distances between positions."""
    distances = []
    for i in range(len(positions)):
        for j in range(i + 1, len(positions)):
            distances.append(positions[j] - positions[i])
    return distances


def kasiski_test(ciphertext: str, seq_len: int = 3) -> dict:
    """Perform Kasiski's test on the ciphertext.

    Steps:
      1. Find repeated sequences (trigrams by default).
      2. Compute distances between each occurrence of repeated sequences.
      3. Factor the distances and find the GCD of all distances.
      4. The most likely key lengths are the common factors.

    Returns a dict with:
      - repeated_sequences: dict of sequence -> positions
      - distances: list of all distances found
      - likely_key_lengths: list of (key_length, count) sorted by frequency
    """
    repeated = find_repeated_sequences(ciphertext, seq_len)

    all_distances = []
    for seq, positions in repeated.items():
        all_distances.extend(compute_distances(positions))

    if not all_distances:
        return {
            'repeated_sequences': {},
            'distances': [],
            'likely_key_lengths': [],
        }

    # Count how many distances are divisible by each candidate key length
    factor_counts = defaultdict(int)
    for d in all_distances:
        for f in range(2, d + 1):
            if d % f == 0:
                factor_counts[f] += 1

    # Sort factors by how many distances they divide (descending)
    likely_key_lengths = sorted(factor_counts.items(), key=lambda x: -x[1])

    return {
        'repeated_sequences': dict(repeated),
        'distances': all_distances,
        'likely_key_lengths': likely_key_lengths,
    }


# ── Demo ─────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print("=" * 60)
    print("  VIGENERE CIPHER — Encryption & Decryption")
    print("=" * 60)

    plaintext = "ATTACKATDAWN"
    key = "LEMON"

    ciphertext = vigenere_encrypt(plaintext, key)
    decrypted = vigenere_decrypt(ciphertext, key)

    print(f"  Plaintext:  {plaintext}")
    print(f"  Key:        {key}")
    print(f"  Ciphertext: {ciphertext}")
    print(f"  Decrypted:  {decrypted}")
    print(f"  Match:      {plaintext == decrypted}")

    # Longer example with mixed case and spaces
    print()
    plaintext2 = "The quick brown fox jumps over the lazy dog"
    key2 = "SECRET"

    ciphertext2 = vigenere_encrypt(plaintext2, key2)
    decrypted2 = vigenere_decrypt(ciphertext2, key2)

    print(f"  Plaintext:  {plaintext2}")
    print(f"  Key:        {key2}")
    print(f"  Ciphertext: {ciphertext2}")
    print(f"  Decrypted:  {decrypted2}")
    print(f"  Match:      {plaintext2 == decrypted2}")

    # ── Kasiski's Test Demo ──────────────────────────────────────────────
    print()
    print("=" * 60)
    print("  KASISKI'S TEST — Key Length Estimation")
    print("=" * 60)

    # Encrypt a longer text with a short key to make Kasiski's test meaningful
    long_plaintext = (
        "CRYPTOGRAPHY IS THE PRACTICE AND STUDY OF TECHNIQUES FOR "
        "SECURE COMMUNICATION IN THE PRESENCE OF THIRD PARTIES "
        "CALLED ADVERSARIES MORE GENERALLY CRYPTOGRAPHY IS ABOUT "
        "CONSTRUCTING AND ANALYZING PROTOCOLS THAT PREVENT THIRD "
        "PARTIES OR THE PUBLIC FROM READING PRIVATE MESSAGES"
    )
    kasiski_key = "KEY"  # key length = 3

    long_ciphertext = vigenere_encrypt(long_plaintext, kasiski_key)
    print(f"\n  Plaintext (first 60 chars): {long_plaintext[:60]}...")
    print(f"  Key: {kasiski_key} (length = {len(kasiski_key)})")
    print(f"  Ciphertext (first 60 chars): {long_ciphertext[:60]}...")

    result = kasiski_test(long_ciphertext)

    print(f"\n  Repeated sequences found: {len(result['repeated_sequences'])}")
    # Show a few repeated sequences
    for seq, positions in list(result['repeated_sequences'].items())[:5]:
        print(f"    '{seq}' at positions: {positions}")

    print(f"\n  Total distances computed: {len(result['distances'])}")

    print("\n  Most likely key lengths (top 10):")
    for length, count in result['likely_key_lengths'][:10]:
        marker = " <-- actual key length!" if length == len(kasiski_key) else ""
        print(f"    Length {length:3d}: supported by {count:3d} distances{marker}")

    # Second Kasiski test with key length 5
    print()
    print("-" * 60)
    kasiski_key2 = "HELLO"  # key length = 5

    long_ciphertext2 = vigenere_encrypt(long_plaintext, kasiski_key2)
    print(f"  Key: {kasiski_key2} (length = {len(kasiski_key2)})")

    result2 = kasiski_test(long_ciphertext2)
    print(f"  Repeated sequences found: {len(result2['repeated_sequences'])}")

    print("\n  Most likely key lengths (top 10):")
    for length, count in result2['likely_key_lengths'][:10]:
        marker = " <-- actual key length!" if length == len(kasiski_key2) else ""
        print(f"    Length {length:3d}: supported by {count:3d} distances{marker}")
