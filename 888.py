import argparse
import ctypes
import os
import platform
import signal
import sys
import random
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

# ========= Main =========
def main():
    parser = argparse.ArgumentParser(description="Fast CPU Kangaroo", epilog="Optimised version")
    parser.add_argument("-p", "--pubkey", required=True, help="Public key in hex format")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: all-1)")
    parser.add_argument("-dp", type=int, default=12, help="Distinguished point size (default=12)")
    parser.add_argument("-mx", type=int, default=9, help="Max step size (default=9)")
    parser.add_argument("--random", action="store_true", help="Enable random subrange search mode")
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

    print(f"[+] Starting FAST CPU Kangaroo")
    print(f"[+] Threads: {ncore}, DP: {args.dp}, MaxStep: {args.mx}")
    print(f"[+] Range: {hex(a)} : {hex(b)}")
    print(f"[+] Range Size: ~2^{(b-a).bit_length()} keys")
    if args.random:
        print("[+] Random mode enabled")

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    while True:
        if args.random:
            subrange_size = 2**40  # ~1 million keys per attempt
            rand_start = random.randint(a, b - subrange_size)
            rand_end = rand_start + subrange_size
            print(f"\r[+] Random Range: {hex(rand_start)} : {hex(rand_end)}", end="", flush=True)
            pvk_found = run_cpu_kangaroo(rand_start, rand_end, args.dp, ncore, args.mx, upub, ice)
        else:
            print("\r[+] Searching...", end="", flush=True)
            pvk_found = run_cpu_kangaroo(a, b, args.dp, ncore, args.mx, upub, ice)

        if int.from_bytes(pvk_found, "big") != 0:
            print("\n============== KEY FOUND ==============")
            print("Private Key: 0x" + pvk_found.hex())
            with open("KEYFOUND.txt", "a") as fw:
                fw.write(f"Private Key: 0x{pvk_found.hex()}\n")
            break

if __name__ == "__main__":
    main()
