"""Shannon entropy calculation for URL components."""

import math
from collections import Counter


def shannon_entropy(text: str) -> float:
    """
    Calculate Shannon entropy of a string.

    Higher entropy indicates more randomness — common in DGA domains
    and heavily obfuscated URLs.

    Returns 0.0 for empty strings.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = -sum(
        (c / length) * math.log2(c / length)
        for c in counts.values()
        if c > 0
    )
    return round(entropy, 6)
