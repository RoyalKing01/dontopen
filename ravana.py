#!/usr/bin/env python3
"""
Two-herd Pollard's Kangaroo (toy multiplicative group version).

Safe educational code — uses a small prime multiplicative group (mod p).
DO NOT use this for real Bitcoin/secp256k1 keys.

Implements:
 - precomputed jump table jP (g^{2^i})
 - jump distances jD (2^i)
 - herd initialization (random starts for tame and wild)
 - distinguished points stored in a hash table
 - collision detection between a tame DP and a wild DP
"""
import random
import math
import time
from collections import defaultdict

# ----------------------
# Toy group parameters
# ----------------------
# Small prime (Mersenne-like) for quick testing — change only for toy experiments.
p = 2_147_483_647  # 2^31 - 1 (prime)
g = 5               # generator (toy)

# ----------------------
# Problem interval
# ----------------------
k1 = 1_000_000                 # lower bound of secret exponent
L_bits = 20                    # interval length = 2^L_bits (tune for runtime)
L = 1 << L_bits
k2 = k1 + L - 1

# ----------------------
# Kangaroo parameters (tunable)
# ----------------------
herd_size = 16                 # number of kangaroos per herd (parallel simulated)
# n = floor(log2(sqrt(L))) + 1 as in your description
n = int(math.floor(math.log2(math.sqrt(L)))) + 1
dp_bits = max(12, L_bits // 2) # number of zero-low-bits to mark a Distinguished Point (adjust)
DP_MASK = (1 << dp_bits) - 1
S_max = 1 << (min(12, max(6, L_bits // 4)))  # max jump size; tradeoff precompute/time

# ----------------------
# Helpers
# ----------------------
def modinv(x):
    """Modular inverse using Fermat (p prime)."""
    return pow(x, p - 2, p)

# ----------------------
# Precompute jumps jD and jP
# ----------------------
jD = [1 << i for i in range(n)]           # distances [1,2,4,...,2^{n-1}]
jP = [pow(g, d, p) for d in jD]           # group elements g^{2^i}

# ----------------------
# Step index function
# ----------------------
def jump_index(group_element):
    """
    Deterministic small-index selection from current group element.
    Use integer representation modulo n. For EC you'd use X coord bits.
    """
    # Ensure we have an integer in range 0..n-1
    return int(group_element % n)

# ----------------------
# Distinguished point test
# ----------------------
def is_distinguished(group_element):
    # Use low dp_bits bits equal zero as the DP test
    return (group_element & DP_MASK) == 0

# ----------------------
# Kangaroo: two-herd run
# ----------------------
def two_herd_kangaroo(g, h, k1, k2,
                      herd_size=herd_size,
                      max_rounds_factor=4):
    """
    g: generator
    h: target value (g^secret mod p)
    k1,k2: bounds (inclusive) where secret lies
    herd_size: number of kangaroos in each herd
    max_rounds_factor: multiply expected rounds (safety limit)
    """
    L = k2 - k1 + 1
    n_local = n

    # Initialize herds
    tame = []
    wild = []

    # Precompute modular inverse for negative wild offsets
    inv_g = modinv(g)

    for _ in range(herd_size):
        # tame: random offset in [0, L-1]
        t_offset = random.randrange(0, L)
        tame_pos = pow(g, k1 + t_offset, p)  # (k1 + t_offset)*G => g^{k1+t_offset}
        tame_dist = t_offset                  # distance relative to k1 (only offset so far)
        tame.append([tame_pos, tame_dist])

        # wild: random offset in [0, L-1], then shift by -L//2 to center around 0
        w_offset = random.randrange(0, L)
        w_initial = w_offset - (L // 2)       # can be negative
        # compute g^{w_initial} safely
        if w_initial >= 0:
            g_winit = pow(g, w_initial, p)
        else:
            g_winit = pow(inv_g, -w_initial, p)
        wild_pos = (h * g_winit) % p         # wild initial: P * g^{w_initial}
        wild_dist = w_initial                 # distance can be negative
        wild.append([wild_pos, wild_dist])

    # Hashtable for distinguished points: maps group_element -> list of (herd_tag, dist)
    # herd_tag: 'T' for tame, 'W' for wild
    dptable = defaultdict(list)

    # Expected sqrt(L) is the ballpark. We'll run until some multiple of sqrt(L) loops.
    expected_steps = int(2.08 * math.sqrt(L))
    # We'll set a maximum total per-kangaroo steps
    max_steps_per_kangaroo = max(1000, max_rounds_factor * expected_steps // herd_size)

    print(f"Two-herd Kangaroo (toy) starting. L = {L}, sqrt(L) ≈ {math.sqrt(L):.2f}")
    print(f"n = {n_local}, S_max = {S_max}, DP bits = {dp_bits}")
    print(f"herd_size = {herd_size}, max steps per kangaroo ≈ {max_steps_per_kangaroo}")

    start_time = time.time()
    steps = 0

    # iterate until collision or limit reached
    for step_round in range(max_steps_per_kangaroo):
        # advance every tame kangaroo one hop
        for i in range(herd_size):
            pos, dist = tame[i]
            idx = jump_index(pos)
            # hop: pos *= g^{jD[idx]} (group add)
            pos = (pos * jP[idx]) % p
            dist += jD[idx]
            tame[i] = [pos, dist]

            if is_distinguished(pos):
                # store DP
                dptable[pos].append(('T', dist))

                # check for collision with wild records at same group element
                for tag, wdist in dptable[pos]:
                    if tag == 'W':
                        # collision between tame and wild
                        k_candidate = k1 + dist - wdist
                        # candidate may be negative or out of bounds; verify
                        if k1 <= k_candidate <= k2 and pow(g, k_candidate, p) == h:
                            elapsed = time.time() - start_time
                            print(f"[+] Collision found after {steps} group ops (~{elapsed:.2f}s)")
                            return int(k_candidate)
            steps += 1

        # advance every wild kangaroo one hop
        for i in range(herd_size):
            pos, dist = wild[i]
            idx = jump_index(pos)
            pos = (pos * jP[idx]) % p
            dist += jD[idx]
            wild[i] = [pos, dist]

            if is_distinguished(pos):
                dptable[pos].append(('W', dist))
                # check for collision with tame records
                for tag, tdist in dptable[pos]:
                    if tag == 'T':
                        k_candidate = k1 + tdist - dist
                        if k1 <= k_candidate <= k2 and pow(g, k_candidate, p) == h:
                            elapsed = time.time() - start_time
                            print(f"[+] Collision found after {steps} group ops (~{elapsed:.2f}s)")
                            return int(k_candidate)
            steps += 1

    elapsed = time.time() - start_time
    print(f"[-] No collision found after {steps} hops (~{elapsed:.2f}s). Try raising limits or parameters.")
    return None

# ----------------------
# Demo / self-test
# ----------------------
if __name__ == "__main__":
    # Choose a secret in [k1, k2]
    secret = random.randrange(k1, k2 + 1)
    h = pow(g, secret, p)
    print(f"[demo] Secret chosen in [{k1},{k2}] (hidden). Running two-herd kangaroo...")
    found = two_herd_kangaroo(g, h, k1, k2, herd_size=herd_size)
    if found is None:
        print("Result: not found. (Adjust parameters: herd_size, L_bits, dp_bits, S_max or increase max rounds.)")
    else:
        print(f"Result: found secret = {found}, correct? {found == secret}")
