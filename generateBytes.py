"""Generate payload octets without an external blab binary."""

import os
import random


def generate_bytes(num_of_bytes, mode):
    if not isinstance(num_of_bytes, int) or num_of_bytes < 0:
        raise ValueError("num_of_bytes must be a non-negative integer")
    if mode == "standard":
        length = num_of_bytes
    elif mode == "random":
        length = random.randint(1, 63)
    else:
        raise ValueError(f"unknown byte generation mode: {mode}")
    return list(os.urandom(length))
