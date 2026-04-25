#!/usr/bin/env python3
import argparse
import ctypes
import os
import platform
import signal
import sys
import random
import time
import math
from ecdsa import SECP256k1
import multiprocessing

# ========= Utility: Public Key Handling =========
def decompress_pubkey(pub_hex: str) -> bytes:
    """Decompress compressed secp256k1 public key into uncompressed 65-byte bytes."""
    prefix = int(pub_hex[:2], 16)
    x = int(pub_hex[2:], 16)
    curve = SECP256k1.curve
    p = curve.p()
    alpha = (pow(x, 3, p) + 7) % p
    beta = pow(alpha, (p + 1) // 4, p)
    # choose y with parity matching prefix
    y = beta if (beta & 1) == (prefix & 1) else (p - beta)
    return bytes.fromhex('04' + format(x, '064x') + format(y, '064x'))

def pub2upub(pub_hex: str) -> bytes:
    """Convert compressed/uncompressed hex pubkey to 65-byte uncompressed bytes."""
    s = pub_hex.strip().lower()
    if s.startswith('04') and len(s) == 130:
        return bytes.fromhex(s)
    if (s.startswith('02') or s.startswith('03')) and len(s) == 66:
        return decompress_pubkey(s)
    raise ValueError("Invalid public key format (expect 33-byte compressed or 65-byte uncompressed in hex)")

# ========= Parse & Validate Range =========
def parse_keyspace(keyspace_str: str):
    try:
        start_hex, end_hex = keyspace_str.split(":")
        a = int(start_hex, 16)
        b = int(end_hex, 16)
    except Exception:
        raise ValueError("[-] Keyspace must be in format hexmin:hexmax (both hex, no 0x)")
    if a >= b:
        raise ValueError("[-] Invalid range: min must be < max")
    # Keep inside secp256k1 order
    curve_order = SECP256k1.order
    if a < 1 or b >= curve_order:
        raise ValueError(f"[-] Range must be within [1, n-1]; n = {hex(curve_order)}")
    return a, b

# ========= Formatting helpers =========
def fmt_pow2(x: float) -> str:
    """Format a positive number as 2^k with two decimals in exponent."""
    if x <= 0:
        return "2^0.00"
    k = math.log(x, 2)
    return f"2^{k:.2f}"

def fmt_duration(seconds: float) -> str:
    if seconds is None or math.isinf(seconds) or seconds <= 0:
        return "ETA: --"
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    d, h = divmod(h, 24)
    if d > 0:
        return f"ETA: {d}d {h}h {m}m"
    if h > 0:
        return f"ETA: {h}h {m}m {s}s"
    if m > 0:
        return f"ETA: {m}m {s}s"
    return f"ETA: {s}s"

# ========= Core Runner =========
def run_cpu_kangaroo_range(start_int, end_int, dp, ncpu, mx, upub_bytes, ice, jump_start=None) -> bytes:
    """Run Kangaroo DLL once within [start_int, end_int], starting near jump_start if given."""
    if jump_start is None:
        jump_start = random.randint(start_int, end_int)
    # Use fixed-length, null-terminated C strings (up to 64 hex chars + null)
    st_hex = ctypes.create_string_buffer(f"{jump_start:x}".encode(), 66)
    en_hex = ctypes.create_string_buffer(f"{end_int:x}".encode(), 66)
    res = ctypes.create_string_buffer(32)  # 32-byte raw result
    upub_buf = ctypes.create_string_buffer(upub_bytes)  # 65 bytes

    ice.run_cpu_kangaroo(st_hex, en_hex, dp, ncpu, mx, res, upub_buf)
    return bytes(res[:32])

# ========= Main =========
def main():
    parser = argparse.ArgumentParser(
        description="Fast CPU Kangaroo (Exact-Range + Random Jump Mode + Jump Counter)",
        epilog="Estimated jumps based on DP=2^dp and √N theory."
    )
    parser.add_argument("-p", "--pubkey", required=True, help="Public key in hex format")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: all-1)")
    parser.add_argument("-dp", type=int, default=12, help="Distinguished point size (default=12)")
    parser.add_argument("-mx", type=int, default=9, help="Max step size (default=9)")
    parser.add_argument("--progress-every", type=float, default=5.0, help="Seconds between progress prints")
    parser.add_argument("--kfactor", type=float, default=1.30,
                        help="Expected-jumps constant * sqrt(N). Kangaroo/rho ~1.2–2.0. Default 1.30.")
    parser.add_argument("--jpr", type=float, default=None,
                        help="Override: estimated Jumps Per Run (default ~2^dp). Example: --jpr 1.5e6")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for reproducible jumps")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    # Parse & validate range
    a, b = parse_keyspace(args.keyspace)
    N = b - a
    sqrtN = math.sqrt(N)
    expected_jumps = args.kfactor * sqrtN  # theoretical expected work
    expected_pow2 = math.log(expected_jumps, 2)

    # Limit cores
    max_cores = max(1, multiprocessing.cpu_count() - 1)
    ncore = args.ncore if args.ncore else max_cores
    ncore = max(1, min(ncore, multiprocessing.cpu_count()))

    # Load DLL/SO
    if platform.system().lower().startswith("win"):
        pathdll = os.path.realpath("Kangaroo_CPU.dll")
    else:
        pathdll = os.path.realpath("Kangaroo_CPU.so")
    if not os.path.exists(pathdll):
        print(f"[-] Missing {pathdll}")
        sys.exit(1)

    ice = ctypes.CDLL(pathdll)
    # Safer argtypes: last two are raw buffers
    ice.run_cpu_kangaroo.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p,   # start_hex, end_hex
        ctypes.c_int, ctypes.c_int, ctypes.c_int,  # dp, ncpu, mx
        ctypes.c_void_p, ctypes.c_void_p    # result buffer (32), upub buffer (65)
    ]

    # Some builds need explicit init; if symbol doesn't exist, ignore.
    try:
        ice.init_kangaroo_lib()
    except Exception:
        pass

    upub = pub2upub(args.pubkey)

    # Estimated jumps per DLL invocation:
    # With DP bits 'dp', avg distance between distinguished points ≈ 2^dp steps.
    # Treat one run as reaching (or attempting) one DP cycle.
    est_jpr = args.jpr if args.jpr is not None else float(1 << args.dp)

    print("[+] FAST CPU Kangaroo (Jump Mode) with progress")
    print(f"[+] Threads: {ncore}, DP: {args.dp}, MaxStep: {args.mx}")
    print(f"[+] Range: {hex(a)} : {hex(b)}")
    print(f"[+] Range Size: {N} (~{fmt_pow2(N)}) keys")
    print(f"[+] Expected work: ~{expected_jumps:.3e} jumps (~2^{expected_pow2:.2f}) with k={args.kfactor}")
    print(f"[+] Est. jumps per run: {est_jpr:.3e} (~{fmt_pow2(est_jpr)})")
    print("[+] Press Ctrl+C to stop.\n")

    # Graceful exit on Ctrl+C
    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    # Progress counters
    t0 = time.time()
    last_print = t0
    loops = 0
    jumps_done = 0.0  # estimated

    while True:
        loops += 1
        # Random jump start inside [a, b]
        jump_start = random.randint(a, b)
        pvk_found = run_cpu_kangaroo_range(a, b, args.dp, ncore, args.mx, upub, ice, jump_start=jump_start)

        # Update estimated jumps
        jumps_done += est_jpr

        # Check result (non-zero 32-byte buffer)
        if int.from_bytes(pvk_found, "big") != 0:
            elapsed = time.time() - t0
            rate = jumps_done / elapsed if elapsed > 0 else 0.0
            print("\n============== KEY FOUND ==============")
            print("Private Key: 0x" + pvk_found.hex())
            print(f"Estimated jumps: {jumps_done:.3e} ({fmt_pow2(jumps_done)})")
            print(f"Elapsed: {elapsed:.2f}s | Jumps/s ≈ {rate:.3e}")
            with open("KEYFOUND.txt", "a") as fw:
                fw.write(f"Private Key: 0x{pvk_found.hex()}\n")
            break

        # Progress print
        now = time.time()
        if now - last_print >= args.progress_every:
            elapsed = now - t0
            rate = jumps_done / elapsed if elapsed > 0 else 0.0
            remaining = max(0.0, expected_jumps - jumps_done)
            eta = remaining / rate if rate > 0 else None

            # "Count 2^x / 2^y" style
            num = fmt_pow2(jumps_done)
            den = f"2^{expected_pow2:.2f}"
            print(
                f"\r[Count {num}/{den} | loops={loops} | jumps≈{jumps_done:.3e} | "
                f"j/s≈{rate:.3e} | {fmt_duration(eta)}] ",
                end="", flush=True
            )
            last_print = now

if __name__ == "__main__":
    main()
