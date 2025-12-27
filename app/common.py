"""Shared utilities for the DNS tunneling lab."""

from __future__ import annotations

import base64
import math
import string
from collections import Counter
from typing import Iterable, List


BASE32_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy for the given text."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def base32_encode_no_padding(data: bytes) -> str:
    """Return RFC4648 base32 without padding characters."""
    return base64.b32encode(data).decode("ascii").rstrip("=")


def base32_decode_no_padding(data: str) -> bytes:
    """Decode RFC4648 base32 without padding, tolerating missing padding."""
    cleaned = data.strip().upper()
    # Pad to a multiple of 8 characters for base32 decoding
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + padding, casefold=True)


def chunk_text(text: str, max_len: int) -> List[str]:
    """Split text into chunks no longer than max_len characters."""
    if max_len <= 0:
        raise ValueError("max_len must be positive")
    return [text[i : i + max_len] for i in range(0, len(text), max_len)]


def to_dns_labels(encoded: str, label_limit: int = 63) -> List[str]:
    """Split an encoded payload into DNS-safe labels."""
    # Leave a little space so we can prepend session IDs comfortably.
    label_size = min(label_limit, 63)
    return chunk_text(encoded, label_size)


def base32_ratio(text: str) -> float:
    """Return fraction of characters that belong to the base32 alphabet."""
    if not text:
        return 0.0
    return sum(1 for ch in text.upper() if ch in BASE32_ALPHABET) / len(text)


def is_base32ish_label(label: str, threshold: float = 0.8) -> bool:
    """Heuristic check for labels that mostly contain base32 characters."""
    if not label:
        return False
    if any(ch in string.punctuation for ch in label):
        return False
    return base32_ratio(label) >= threshold
