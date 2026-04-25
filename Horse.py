import argparse
import ctypes
import os
import platform
import signal
import sys
import hashlib
from ecdsa import SECP256k1
import multiprocessing
import time

# ========= Bitcoin Address Utilities =========
def ripemd160(x: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(x)
    return h.digest()

def sha256(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()

def hash160(x: bytes) -> bytes:
    return ripemd160(sha256(x))

def b58encode(b: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(b, "big")
    res = ""
    while n > 0:
        n, r = divmod(n, 58)
        res = alphabet[r] + res
    pad = 0
    for byte in b:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + res

def pub_to_p2pkh(pub_bytes: bytes) -> str:
    h160 = hash160(pub_bytes)
    prefix = b"\x00" + h160  # mainnet P2PKH
    checksum = sha256(sha256(prefix))[:4]
    return b58encode(prefix + checksum)

# ========= Public Key Handling =========
def decompress_pubkey(pub_hex):
    """Decompress compressed secp256k1 public key into uncompressed bytes."""
    prefix = int(pub_hex[:2], 16)
    x = int(pub_hex[2:], 16)
    curve = SECP256k1.curve
    p = curve.p()
    alpha = (pow(x, 3, p) + 7) % p
    beta = pow(alpha, (p + 1) // 4, p)
    y = beta if (beta % 2 == (prefix % 2)) else p - beta
    return bytes.fromhex("04" + format(x, "064x") + format(y, "064x"))

def pub2upub(pub_hex):
    pub_hex = pub_hex.lower()
    if pub_hex.startswith("04") and len(pub_hex) == 130:
        return bytes.fromhex(pub_hex)
    elif pub_hex.startswith("02") or pub_hex.startswith("03"):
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
    parser = argparse.ArgumentParser(description="Fast CPU Kangaroo with Jump Search (Pubkey/Address mode)")
    parser.add_argument("-p", "--pubkey", help="Target public key in hex format")
    parser.add_argument("-a", "--address", help="Target Bitcoin address (P2PKH supported)")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: all-1)")
    parser.add_argument("-dp", type=int, default=12, help="Distinguished point size (default=12)")
    parser.add_argument("-mx", type=int, default=9, help="Max step size (default=9)")
    parser.add_argument("-jump", type=int, default=2**24, help="Jump size in keys (default: 2^24)")
    parser.add_argument("-chunksize", type=int, default=2**20, help="Range size per search (default: 2^20)")
    args = parser.parse_args()

    if not args.pubkey and not args.address:
        print("[-] You must provide either -p <pubkey> or -a <address>")
        sys.exit(1)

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

    if args.pubkey:
        upub = pub2upub(args.pubkey.strip())
        mode = "pubkey"
        print(f"[+] Target pubkey: {args.pubkey}")
    else:
        target_addr = args.address.strip()
        # Hack: use dummy pubkey (library needs something)
        upub = pub2upub("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
        mode = "address"
        print(f"[+] Target address: {target_addr}")

    print(f"[+] Starting FAST CPU Kangaroo ({mode}-mode) with Jump Search")
    print(f"[+] Threads: {ncore}, DP: {args.dp}, MaxStep: {args.mx}")
    print(f"[+] Range: {hex(a)} : {hex(b)}")
    print(f"[+] Range Size: ~2^{(b-a).bit_length()} keys")
    print(f"[+] Jump size: {args.jump} | Chunk size: {args.chunksize}")

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    current = a
    while current < b:
        chunk_end = min(current + args.chunksize, b)
        print(f"\n[+] Searching chunk {hex(current)} : {hex(chunk_end)}")

        pvk_found = run_cpu_kangaroo(current, chunk_end, args.dp, ncore, args.mx, upub, ice)

        if int.from_bytes(pvk_found, "big") != 0:
            priv_hex = pvk_found.hex()
            if mode == "pubkey":
                print("\n============== KEY FOUND ==============")
                print("Private Key: 0x" + priv_hex)
                with open("KEYFOUND.txt", "a") as fw:
                    fw.write(f"Private Key: 0x{priv_hex}\n")
                break
            elif mode == "address":
                # Convert priv -> pub -> addr
                from ecdsa import SigningKey
                priv_int = int.from_bytes(pvk_found, "big")
                sk = SigningKey.from_secret_exponent(priv_int, curve=SECP256k1)
                vk = sk.verifying_key
                pub_bytes = b"\x04" + vk.to_string()
                candidate_addr = pub_to_p2pkh(pub_bytes)
                if candidate_addr == target_addr:
                    print("\n============== KEY FOUND ==============")
                    print("Private Key: 0x" + priv_hex)
                    print("Address: " + candidate_addr)
                    with open("KEYFOUND.txt", "a") as fw:
                        fw.write(f"Private Key: 0x{priv_hex} | Address: {candidate_addr}\n")
                    break

        # jump forward
        current += args.jump
        time.sleep(0.05)

    print("\n[+] Search finished (end of range).")

if __name__ == "__main__":
    main()
