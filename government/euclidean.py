"""Euclidean algorithms used in the cryptography coursework."""

def gcd(a: int, b: int) -> int:
    a, b = abs(int(a)), abs(int(b))
    while b:
        a, b = b, a % b
    return a

def extended_gcd(a: int, b: int):
    """Return (g, x, y) such that a*x + b*y == g == gcd(a,b)."""
    old_r, r = int(a), int(b)
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:
        old_r, old_s, old_t = -old_r, -old_s, -old_t
    return old_r, old_s, old_t

def mod_inverse(a: int, modulus: int) -> int:
    if modulus <= 1:
        raise ValueError("Modulus must be greater than 1.")
    g, x, _ = extended_gcd(a, modulus)
    if g != 1:
        raise ValueError(f"{a} has no modular inverse modulo {modulus}.")
    return x % modulus
