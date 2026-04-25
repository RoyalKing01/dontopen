#!/usr/bin/env python3
import sys
import time

# SECP256K1 parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y

def mod_inverse(a, m=P):
    return pow(a, m - 2, m)

def point_add(p1, p2):
    if p1.x == 0 and p1.y == 0:
        return p2
    if p2.x == 0 and p2.y == 0:
        return p1
    if p1.x == p2.x and p1.y != p2.y:
        return Point(0, 0)
    if p1.x == p2.x:
        # point double
        lam = (3 * p1.x * p1.x * mod_inverse(2 * p1.y, P)) % P
    else:
        lam = ((p2.y - p1.y) * mod_inverse(p2.x - p1.x, P)) % P
    x3 = (lam * lam - p1.x - p2.x) % P
    y3 = (lam * (p1.x - x3) - p1.y) % P
    return Point(x3, y3)

def point_multiply(k, point=None):
    if point is None:
        point = Point(Gx, Gy)
    result = Point(0, 0)
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result

def parse_pubkey(pub_hex):
    pub_hex = pub_hex.lower().strip()
    if pub_hex.startswith('04') and len(pub_hex) == 130:
        x = int(pub_hex[2:66], 16)
        y = int(pub_hex[66:], 16)
        return Point(x, y)
    elif pub_hex.startswith('02') or pub_hex.startswith('03'):
        # compressed key
        x = int(pub_hex[2:], 16)
        y_sq = (pow(x, 3, P) + 7) % P
        y = pow(y_sq, (P + 1) // 4, P)
        if (pub_hex.startswith('03') and y % 2 == 0) or (pub_hex.startswith('02') and y % 2 == 1):
            y = P - y
        return Point(x, y)
    else:
        raise ValueError("Invalid public key format")

def main():
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <public_key> <start_hex> <end_hex>")
        print("Example: ./script.py 02abcdef... 0x1 0x10000")
        sys.exit(1)
    pubkey_hex = sys.argv[1]
    start_hex = sys.argv[2]
    end_hex = sys.argv[3]

    target_point = parse_pubkey(pubkey_hex)
    start = int(start_hex, 16)
    end = int(end_hex, 16)

    print(f"Target public key: ({hex(target_point.x)}, {hex(target_point.y)})")
    print(f"Searching for private key in range: {hex(start)} - {hex(end)}")
    print("Starting...")

    # Jump table with small fixed steps
    jumps = [1, 2, 4, 8, 16, 32, 64, 128]
    jump_points = [point_multiply(d) for d in jumps]

    tame_k = start
    tame_point = point_multiply(tame_k)
    wild_k = 0
    wild_point = target_point

    start_time = time.time()

    while True:
        # Tame
        idx = tame_point.x & 0x7  # 3 bits, range 0-7
        d = jumps[idx]
        tame_k += d
        tame_point = point_add(tame_point, jump_points[idx])

        if start <= tame_k <= end:
            verify_point = point_multiply(tame_k)
            if verify_point.x == target_point.x and verify_point.y == target_point.y:
                print(f"Found private key: {hex(tame_k)}")
                print(f"Time elapsed: {time.time() - start_time:.2f} seconds")
                break

        # Wild
        idx = wild_point.x & 0x7
        d = jumps[idx]
        wild_k += d
        wild_point = point_add(wild_point, jump_points[idx])

        if start <= wild_k <= end:
            key_candidate = (tame_k - wild_k) % N
            verify_point = point_multiply(key_candidate)
            if verify_point.x == target_point.x and verify_point.y == target_point.y:
                print(f"Found private key: {hex(key_candidate)}")
                print(f"Time elapsed: {time.time() - start_time:.2f} seconds")
                break

        # Stop if both pointers go beyond range
        if tame_k > end and wild_k > end:
            print("Key not found in range.")
            break

if __name__ == "__main__":
    main()