import hashlib
import random
from typing import Dict, Optional
from ecdsa import SECP256k1, ellipticcurve
from ecdsa.numbertheory import square_root_mod_prime

# -------------------
# Utilities
# -------------------
CURVE = SECP256k1
GEN = CURVE.generator
ORDER = CURVE.order

def point_to_bytes(pt):
    x = int(pt.x())
    y = int(pt.y())
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")

def hash_bytes(b: bytes) -> int:
    return int.from_bytes(hashlib.sha256(b).digest(), "big")

def make_jump_table(r: int, max_step: int, seed: Optional[int] = None):
    rnd = random.Random(seed)
    table = [rnd.randint(1, max_step) for _ in range(r)]
    return table, max_step

def is_distinguished(pt, distinguished_bits: int) -> bool:
    x = int(pt.x())
    mask = (1 << distinguished_bits) - 1
    return (x & mask) == 0

def add_scalar_to_point(pt, k: int):
    return pt + (GEN * (k % ORDER))

# -------------------
# Kangaroo Search
# -------------------
def kangaroo_search(
    target_pt,
    a: int,
    b: int,
    r: int = 32,
    max_step: int = 1 << 20,
    distinguished_bits: int = 20,
    seed: Optional[int] = None,
) -> Optional[int]:
    if not (0 <= a <= b < ORDER):
        raise ValueError("Require 0 <= a <= b < ORDER")

    jumps, max_step_val = make_jump_table(r, max_step, seed=seed)

    # Tame phase
    tame_map: Dict[bytes, int] = {}
    tame_start_exponent = b % ORDER
    tame_pt = GEN * tame_start_exponent
    tame_steps = 0

    while True:
        if is_distinguished(tame_pt, distinguished_bits):
            tame_map[point_to_bytes(tame_pt)] = tame_start_exponent + tame_steps

        idx = hash_bytes(point_to_bytes(tame_pt)) % r
        step = jumps[idx]
        tame_pt = add_scalar_to_point(tame_pt, step)
        tame_steps += step

        if tame_steps > 4 * (b - a) + max_step_val:
            break

    # Wild phase
    wild_pt = target_pt
    wild_steps = 0

    while True:
        pb = point_to_bytes(wild_pt)
        if is_distinguished(wild_pt, distinguished_bits):
            if pb in tame_map:
                tame_exp = tame_map[pb]
                k_candidate = (tame_exp - wild_steps) % ORDER
                if a <= k_candidate <= b:
                    return k_candidate

        idx = hash_bytes(point_to_bytes(wild_pt)) % r
        step = jumps[idx]
        wild_pt = add_scalar_to_point(wild_pt, step)
        wild_steps += step

        if wild_steps > 8 * (b - a) + max_step_val:
            break

    return None

# -------------------
# Decompress Compressed Public Key
# -------------------
def decompress_pubkey(comp_hex: str):
    prefix = comp_hex[:2]
    x = int(comp_hex[2:], 16)
    curve = SECP256k1.curve
    p = curve.p()
    y_sq = (pow(x, 3, p) + curve.a() * x + curve.b()) % p
    y = square_root_mod_prime(y_sq, p)
    if (prefix == "02" and y % 2 != 0) or (prefix == "03" and y % 2 == 0):
        y = p - y
    return ellipticcurve.Point(curve, x, y)

# -------------------
# MAIN
# -------------------
if __name__ == "__main__":
    comp_pub_hex = "03fd5487722d2576cb6d7081426b66a3e2986c1ce8358d479063fb5f2bb6dd5849"
    P = decompress_pubkey(comp_pub_hex)

    a = int("200000000000", 16)
    b = int("3fffffffffff ", 16)

    result = kangaroo_search(
        P,
        a,
        b,
        r=64,
        max_step=1 << 16,
        distinguished_bits=20,
        seed=42
    )

    print("Found k:", result)
