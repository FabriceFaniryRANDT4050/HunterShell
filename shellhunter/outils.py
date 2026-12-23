"""Entropie, décompression et XOR différentiel."""
import math
import zlib
from collections import Counter

from .config import MAX_UNPACK


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def inflate(raw, wbits=15):
    """Décompression bornée : ne dépasse jamais MAX_UNPACK."""
    try:
        return zlib.decompressobj(wbits).decompress(raw, MAX_UNPACK)
    except zlib.error:
        return b""


def delta_xor(data, size):
    n = len(data) - size
    return (int.from_bytes(data[:n], "big") ^ int.from_bytes(data[size:], "big")).to_bytes(n, "big")
