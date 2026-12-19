"""Entropie empirique de Shannon, en bits par octet."""

import math
from collections import Counter


def shannon(content: bytes) -> float:
    return (
        -sum((n / len(content)) * math.log2(n / len(content)) for n in Counter(content).values())
        if content
        else 0.0
    )
