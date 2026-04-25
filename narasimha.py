import argparse
import ctypes
import os
import platform
import signal
import sys
import time
from ecdsa import SECP256k1
import multiprocessing

# ========= Utility: Public Key Handling =========
def decompress_pubkey(pub_hex):
    """Decompress compressed secp256k1 public key into uncompressed bytes."""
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

# ========= Core Runner =========
def run_cpu_kangaroo(start_int, end_int, dp, ncpu, mx, upub_bytes, ice):
    st_hex = ctypes.create_string_buffer(f"{start_int:x}".encode())
    en_hex = ctypes.create_string_buffer(f"{end_int:x}".encode())
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(upub_bytes)

    ice.run_cpu_kangaroo(st_hex, en_hex, dp, ncpu, mx, res, upub_buf)
    return res.raw

def main():
    parser = argparse.ArgumentParser(description="Fast CPU Kangaroo with Speed Fixes", epilog="Optimized for large ranges - handles sub-ranges to avoid DP table slowdowns")
    parser.add_argument("-p", "--pubkey", required=True, help="Public key in hex format")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: all-1)")
    parser.add_argument("-dp", type=int, default=32, help="Distinguished point size (default=32 for large ranges)")
    parser.add_argument("-mx", type=int, default=7, help="Max step size (default=7 for stability)")
    parser.add_argument("-chunk_bits", type=int, default=100, help="Bits per sub-range chunk (default=100; adjust for feasibility)")
    parser.add_argument("-pause", type=int, default=5, help="Pause (seconds) between chunks to reset caches (default=5)")
    args = parser.parse_args()

    # Parse range
    start_hex, end_hex = args.keyspace.split(":")
    a = int(start_hex, 16)
    b = int(end_hex, 16)

    # Limit cores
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
        sys.exit()

    ice = ctypes.CDLL(pathdll)
    ice.run_cpu_kangaroo.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_char_p, ctypes.c_char_p
    ]
    ice.init_kangaroo_lib()

    upub = pub2upub(args.pubkey.strip())

    print(f"[+] Starting FAST CPU Kangaroo (Speed-Optimized)")
    print(f"[+] Threads: {ncore}, DP: {args.dp}, MaxStep: {args.mx}, Chunk Bits: {args.chunk_bits}")
    print(f"[+] Full Range: {hex(a)} : {hex(b)}")
    print(f"[+] Full Range Size: ~2^{(b-a).bit_length()} keys")

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    # Sub-range splitting to avoid cumulative DP table growth
    chunk_size = 1 << args.chunk_bits
    current_start = a
    overall_start = time.time()
    chunk_count = 0

    while current_start < b:
        current_end = min(current_start + chunk_size, b)
        chunk_count += 1
        chunk_start_time = time.time()

        print(f"\n[+] Chunk {chunk_count}: {hex(current_start)} : {hex(current_end)} (~2^{args.chunk_bits} keys)")
        print(f"[+] Expected ops per chunk: ~2^{args.chunk_bits // 2 + 1}")

        pvk_found = run_cpu_kangaroo(current_start, current_end, args.dp, ncore, args.mx, upub, ice)
        chunk_elapsed = time.time() - chunk_start_time

        if int.from_bytes(pvk_found, "big") != 0:
            overall_elapsed = time.time() - overall_start
            print("\n============== KEY FOUND ==============")
            print("Private Key: 0x" + pvk_found.hex())
            print(f"[+] Found in chunk {chunk_count} after {chunk_elapsed:.1f}s (total: {overall_elapsed:.1f}s)")
            with open("KEYFOUND.txt", "a") as fw:
                fw.write(f"Private Key: 0x{pvk_found.hex()}\n")
            sys.exit(0)
        else:
            overall_elapsed = time.time() - overall_start
            print(f"[-] No key in chunk {chunk_count} ({chunk_elapsed:.1f}s | Total: {overall_elapsed:.1f}s)")
            print(f"[+] Progress: ~{(current_end - a) / (b - a) * 100:.4f}%")

        # Pause to reset caches/memory pressure
        if current_start + chunk_size < b:
            print(f"[+] Pausing {args.pause}s before next chunk...")
            time.sleep(args.pause)

        current_start = current_end

    overall_elapsed = time.time() - overall_start
    print(f"\n[-] Search complete: No key found in full range ({overall_elapsed:.1f}s)")

if __name__ == "__main__":
    main()