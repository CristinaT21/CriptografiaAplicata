def index_of_coincidence(text):
    """Calculate the Index of Coincidence for a given text (letters only)."""
    text = [c.upper() for c in text if c.isalpha()]
    n = len(text)
    if n <= 1:
        return 0.0

    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1

    ic = sum(f * (f - 1) for f in freq.values()) / (n * (n - 1))
    return ic


def average_ic_for_key_length(ciphertext, key_length):
    """Split ciphertext into key_length groups and return the average IC."""
    ciphertext = [c.upper() for c in ciphertext if c.isalpha()]
    groups = [[] for _ in range(key_length)]

    for i, c in enumerate(ciphertext):
        groups[i % key_length].append(c)

    ics = [index_of_coincidence(g) for g in groups]
    return sum(ics) / len(ics)


def find_key_length(ciphertext, max_key_length=20):
    """
    Estimate the Vigenère cipher key length using the Index of Coincidence.
    The key length whose groups produce an average IC closest to 0.0667
    is the most likely key length.

    Returns a list of (key_length, average_ic) sorted by IC descending.
    """
    IC_ENGLISH = 0.0667
    results = []

    for kl in range(1, max_key_length + 1):
        avg_ic = average_ic_for_key_length(ciphertext, kl)
        results.append((kl, avg_ic))

    results.sort(key=lambda x: abs(x[1] - IC_ENGLISH))
    return results


if __name__ == "__main__":
    ciphertext = input("Enter the ciphertext: ")
    max_kl = input("Max key length to test (default 20): ").strip()
    max_kl = int(max_kl) if max_kl else 20

    results = find_key_length(ciphertext, max_kl)

    print("\nKey length analysis (sorted by closeness to English IC ≈ 0.0667):\n")
    print(f"{'Key Length':<12} {'Avg IC':<10}")
    print("-" * 22)
    for kl, ic in results:
        print(f"{kl:<12} {ic:<10.4f}")

    best_kl, best_ic = results[0]
    print(f"\nMost likely key length: {best_kl} (IC = {best_ic:.4f})")
