# Task 3: Vigenere Cipher & Kasiski's Test

## Overview

This module implements two classical cryptography components:

1. **Vigenere Cipher** -- a polyalphabetic substitution cipher that uses a keyword to shift each letter by a different amount.
2. **Kasiski's Test** -- a cryptanalysis method that estimates the key length of a Vigenere-encrypted ciphertext by analyzing repeated patterns.

## How to Run

```bash
python vigenere.py
```

This runs the built-in demo which shows encryption/decryption examples and two Kasiski's test analyses with different key lengths.

---

## Vigenere Cipher

### Background

Unlike a simple Caesar cipher (which shifts every letter by the same amount), the Vigenere cipher uses a **repeating keyword** to determine the shift for each letter. This makes single-letter frequency analysis ineffective.

**Encryption formula** for each letter at position *i*:

```
C_i = (P_i + K_(i mod m)) mod 26
```

**Decryption formula**:

```
P_i = (C_i - K_(i mod m)) mod 26
```

Where *P* = plaintext, *C* = ciphertext, *K* = key, and *m* = key length.

### Example

```
Plaintext:  A T T A C K A T D A W N
Key:        L E M O N L E M O N L E
Ciphertext: L X F O P V E F R N H R
```

Each plaintext letter is shifted by the corresponding key letter (A=0, B=1, ..., Z=25).

### Functions

#### `vigenere_encrypt(plaintext: str, key: str) -> str`

Encrypts the plaintext using the Vigenere cipher.

- **Parameters:**
  - `plaintext` -- the message to encrypt (any string)
  - `key` -- the encryption key (alphabetic characters only)
- **Returns:** the encrypted ciphertext
- **Behavior:**
  - Alphabetic characters are shifted by the corresponding key letter
  - Non-alphabetic characters (spaces, punctuation, digits) pass through unchanged
  - The key index only advances on alphabetic characters
  - Letter case is preserved (uppercase stays uppercase, lowercase stays lowercase)

#### `vigenere_decrypt(ciphertext: str, key: str) -> str`

Decrypts the ciphertext by reversing the Vigenere encryption.

- **Parameters:**
  - `ciphertext` -- the encrypted message
  - `key` -- the same key used for encryption
- **Returns:** the original plaintext
- **Behavior:** identical to `vigenere_encrypt` but subtracts the shift instead of adding it

---

## Kasiski's Test

### Background

Kasiski's test (published by Friedrich Kasiski in 1863) exploits the fact that when the same plaintext fragment is encrypted with the same portion of the key, it produces identical ciphertext. The **distance between repeated ciphertext sequences** is therefore a multiple of the key length.

**Algorithm:**
1. Scan the ciphertext for repeated sequences (typically trigrams, i.e., 3-letter sequences)
2. Record the starting position of each occurrence
3. Compute the distances between repeated occurrences
4. Factor these distances -- the key length divides most of them
5. The factor that divides the most distances is the most likely key length

### Functions

#### `find_repeated_sequences(ciphertext: str, seq_len: int = 3) -> dict`

Finds all sequences of `seq_len` characters that appear more than once in the ciphertext.

- **Parameters:**
  - `ciphertext` -- the encrypted text to analyze
  - `seq_len` -- length of sequences to search for (default: 3, i.e., trigrams)
- **Returns:** a dictionary mapping each repeated sequence to a list of starting positions
- **Behavior:**
  - Non-alphabetic characters are stripped before analysis
  - All text is uppercased for uniform comparison

**Example output:**
```python
{'MVW': [0, 173], 'WRR': [13, 175], 'DLC': [69, 201]}
```

#### `compute_distances(positions: list[int]) -> list[int]`

Computes all pairwise distances between a list of positions.

- **Parameters:**
  - `positions` -- list of integer positions where a sequence was found
- **Returns:** list of all pairwise distances

**Example:**
```python
compute_distances([0, 45, 90])  # returns [45, 90, 45]
```

#### `kasiski_test(ciphertext: str, seq_len: int = 3) -> dict`

Performs the full Kasiski's test and returns a detailed analysis.

- **Parameters:**
  - `ciphertext` -- the Vigenere-encrypted text
  - `seq_len` -- sequence length to search for (default: 3)
- **Returns:** a dictionary with three keys:
  - `repeated_sequences` -- dict of sequence to positions (from `find_repeated_sequences`)
  - `distances` -- flat list of all pairwise distances
  - `likely_key_lengths` -- list of `(key_length, count)` tuples sorted by count descending, where `count` is how many distances are divisible by that key length

### Interpreting Results

The `likely_key_lengths` list is sorted so the **most probable key length appears first**. In practice:

- The correct key length typically ranks #1 or in the top 3
- Multiples of the actual key length also score highly (e.g., if key length is 3, then 6, 9, 12... also score well)
- Longer ciphertexts give more reliable results since there are more repeated sequences to analyze

### Demo Output

With key `"KEY"` (length 3), the test correctly identifies length 3 as the top candidate:
```
  Most likely key lengths (top 10):
    Length   3: supported by  19 distances  <-- actual key length!
    Length   5: supported by  10 distances
    Length   7: supported by  10 distances
    ...
```

With key `"HELLO"` (length 5), the test correctly identifies length 5:
```
  Most likely key lengths (top 10):
    Length   5: supported by  16 distances  <-- actual key length!
    Length   3: supported by  10 distances
    ...
```
