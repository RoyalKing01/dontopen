# -*- coding: utf-8 -*-
"""
CPU Kangaroo with checkpointing and chunked search for huge Bitcoin keyspaces
"""

import argparse
import ctypes
import os
import platform
import signal
import sys
from ecdsa import SECP256k1
import multiprocessing
import time

# ==================== Config ====================
CHECKPOINT_FILE = "checkpoint.txt"
CHUNK_SIZE = 2**24  # Number of keys per batch (adjust as needed)
# ===============================================

# ========= Utility: Public Key Handling =========
def decompress_pubkey(pub_hex):
    prefix = int(pub_hex[:2], 16)
    x = int(pub_hex[2:], 16)
    curve = SECP256k1.curve
    p = curve.p()
    alpha = (pow(x, 3, p) + 7) % p
    beta = pow(alpha, (p + 1) // 4, p)
    y = beta if (beta % 2 == (prefix % 2)) else p - beta
    return bytes.fromhex('04' + format(x, '064x') + format(y, '064x'))

def pub2upub(pub_hex):
    pub_hex = pub_hex.lower()
    if pub_hex.startswith('04') and len(pub_hex) == 130:
        return bytes.fromhex(pub_hex)
    elif pub_hex.startswith('02') or pub_hex.startswith('03'):
        return decompress_pubkey(pub_hex)
    else:
        raise ValueError("Invalid public key format")

# ========= Checkpoint Handling =========
def load_checkpoint(start_key):
    if os.path.exists(CHECKPOINT_FILE):
        with open(CHECKPOINT_FILE, "r") as f:
            saved = f.read().strip()
            if saved:
                print(f"[+] Resuming from checkpoint: 0x{saved}")
                return int(saved, 16)
    return start_key

def save_checkpoint(last_key):
    with open(CHECKPOINT_FILE, "w") as f:
        f.write(f"{last_key:x}")

# ========= Core Runner =========
def run_cpu_kangaroo(start_int, end_int, dp, ncpu, mx, upub_bytes, ice):
    st_hex = ctypes.create_string_buffer(f"{start_int:x}".encode())
    en_hex = ctypes.create_string_buffer(f"{end_int:x}".encode())
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(upub_bytes)
    ice.run_cpu_kangaroo(st_hex, en_hex, dp, ncpu, mx, res, upub_buf)
    return res.raw

# ========= Main =========
def main():
    parser = argparse.ArgumentParser(description="FAST CPU Kangaroo with checkpointing")
    parser.add_argument("-p", "--pubkey", required=True, help="Public key in hex format")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: all-1)")
    parser.add_argument("-dp", type=int, default=12, help="Distinguished point size")
    parser.add_argument("-mx", type=int, default=9, help="Max step size")
    parser.add_argument("-chunk", type=int, default=CHUNK_SIZE, help="Keys per batch")
    args = parser.parse_args()

    # Parse range
    start_hex, end_hex = args.keyspace.split(":")
    a = int(start_hex, 16)
    b = int(end_hex, 16)

    # Limit CPU cores
    max_cores = multiprocessing.cpu_count() - 1
    ncore = args.ncore if args.ncore else max_cores
    if ncore > max_cores:
        ncore = max_cores

    # Load DLL/SO
    if platform.system().lower().startswith("win"):
        pathdll = os.path.realpath("Kangaroo_CPU.dll")
    else:
        pathdll = os.path.realpath("Kangaroo_CPU.so")

    if not os.path.exists(pathdll):
        print(f"[-] Missing {pathdll}")
        sys.exit(1)

    ice = ctypes.CDLL(pathdll)
    ice.run_cpu_kangaroo.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_char_p, ctypes.c_char_p
    ]
    ice.init_kangaroo_lib()

    upub = pub2upub(args.pubkey.strip())

    print(f"[+] Starting FAST CPU Kangaroo")
    print(f"[+] Threads: {ncore}, DP: {args.dp}, MaxStep: {args.mx}")
    print(f"[+] Range: {hex(a)} : {hex(b)}")
    print(f"[+] Chunk size: {args.chunk}")
    total_keys = b - a
    print(f"[+] Total keys: ~2^{total_keys.bit_length()}")

    # Load checkpoint
    current = load_checkpoint(a)

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    start_time = time.time()
    while current < b:
        chunk_end = min(current + args.chunk, b)
        pvk_found = run_cpu_kangaroo(current, chunk_end, args.dp, ncore, args.mx, upub, ice)

        elapsed = time.time() - start_time
        processed = chunk_end - a
        progress = processed / total_keys * 100
        rate = processed / elapsed if elapsed > 0 else 0
        print(f"\r[+] Progress: {progress:.6f}% - Elapsed: {elapsed:.2f}s - Rate: {rate:.2f} keys/s", end="")

        if int.from_bytes(pvk_found, "big") != 0:
            print("\n============== KEY FOUND ==============")
            print("Private Key: 0x" + pvk_found.hex())
            with open("KEYFOUND.txt", "a") as fw:
                fw.write(f"Private Key: 0x{pvk_found.hex()}\n")
            break

        current = chunk_end
        save_checkpoint(current)

    print("\n[+] Search Finished")

if __name__ == "__main__":
    main()
