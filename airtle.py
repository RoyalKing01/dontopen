import argparse
import ctypes
import os
import platform
import signal
import sys
import time
import gc
from ecdsa import SECP256k1, SigningKey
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
    elif (pub_hex.startswith('02') or pub_hex.startswith('03')) and len(pub_hex) == 66:
        return decompress_pubkey(pub_hex)
    else:
        raise ValueError("Invalid public key format")

def iter_chunks(start_int, end_int, chunk_bits):
    if chunk_bits is None:
        yield start_int, end_int
        return
    chunk_size = 1 << chunk_bits
    cur = start_int
    while cur < end_int:
        nxt = min(cur + chunk_size, end_int)
        yield cur, nxt
        cur = nxt

def priv_to_uncompressed_pub(priv_int):
    sk = SigningKey.from_secret_exponent(priv_int, curve=SECP256k1)
    return b"\x04" + sk.verifying_key.to_string()

def run_self_test(ice, ncore, dp, mx, reinit_every, hb, tries, range_bits):
    # Known-answer test: recover this private key from its public key on a tiny range.
    test_priv = 0x12345
    size = 1 << range_bits
    half = size >> 1
    test_start = max(1, test_priv - half)
    test_end = test_start + size
    if test_priv >= test_end:
        test_end = test_priv + 1
    test_pub = priv_to_uncompressed_pub(test_priv)

    st_hex = ctypes.create_string_buffer(66)
    en_hex = ctypes.create_string_buffer(66)
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(test_pub)
    st_hex.value = f"{test_start:x}".encode()
    en_hex.value = f"{test_end:x}".encode()

    print("[+] Running self-test...")
    print(f"[+] Test range: {hex(test_start)}:{hex(test_end)} (~2^{(test_end-test_start).bit_length()} keys)")
    print(f"[+] Expected private key: 0x{test_priv:x}")

    last_log = time.time()
    for i in range(1, tries + 1):
        if i % reinit_every == 0:
            try:
                ice.init_kangaroo_lib()
            except Exception:
                pass
        ctypes.memset(res, 0, 32)
        ice.run_cpu_kangaroo(st_hex, en_hex, int(dp), int(ncore), int(mx), res, upub_buf)
        found_int = int.from_bytes(bytes(res[:32]), "big")

        if found_int != 0:
            if found_int == test_priv:
                print(f"[+] Self-test passed on attempt {i}.")
                return True
            print(f"[-] Self-test failed: wrong key recovered 0x{found_int:x}")
            return False

        now = time.time()
        if now - last_log >= hb:
            print(f"\r[+] Self-test searching... attempts={i}/{tries}", end="", flush=True)
            last_log = now

    print("\n[-] Self-test failed: no key found in allotted attempts.")
    return False

def main():
    parser = argparse.ArgumentParser(description="Fast CPU Kangaroo", epilog="Optimised version")
    parser.add_argument("-p", "--pubkey", required=True, help="Public key in hex format")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: all-1)")
    parser.add_argument("-dp", type=int, default=12, help="Distinguished point size (default=12)")
    parser.add_argument("-mx", type=int, default=9, help="Max step size (default=9)")
    parser.add_argument("--hb", type=float, default=2.0, help="Heartbeat interval in seconds")
    parser.add_argument("--reinit-every", type=int, default=1, help="Reinitialize native state every N runs (default=1)")
    parser.add_argument("--chunk-bits", type=int, default=None, help="Optional sub-range size in bits to avoid long-run slowdown")
    parser.add_argument("--cooldown", type=float, default=0.0, help="Optional sleep between runs in seconds")
    parser.add_argument("--self-test", action="store_true", help="Run a built-in known-answer test before normal search")
    parser.add_argument("--self-test-only", action="store_true", help="Run built-in self-test and exit")
    parser.add_argument("--self-test-tries", type=int, default=20, help="Max attempts for self-test (default=20)")
    parser.add_argument("--self-test-range-bits", type=int, default=20, help="Self-test range size as 2^bits (default=20)")
    args = parser.parse_args()

    # Parse range
    start_hex, end_hex = args.keyspace.split(":")
    a = int(start_hex, 16)
    b = int(end_hex, 16)
    if b <= a:
        print("[-] Invalid keyspace: end must be > start")
        sys.exit(1)
    if args.chunk_bits is not None and args.chunk_bits <= 0:
        print("[-] chunk-bits must be > 0 when provided")
        sys.exit(1)
    if args.reinit_every <= 0:
        print("[-] reinit-every must be > 0")
        sys.exit(1)
    if args.self_test_tries <= 0:
        print("[-] self-test-tries must be > 0")
        sys.exit(1)
    if args.self_test_range_bits <= 0:
        print("[-] self-test-range-bits must be > 0")
        sys.exit(1)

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
        sys.exit()

    ice = ctypes.CDLL(pathdll)
    ice.run_cpu_kangaroo.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_void_p
    ]
    ice.run_cpu_kangaroo.restype = None
    ice.init_kangaroo_lib()

    if args.self_test or args.self_test_only:
        ok = run_self_test(
            ice=ice,
            ncore=ncore,
            dp=args.dp,
            mx=args.mx,
            reinit_every=args.reinit_every,
            hb=args.hb,
            tries=args.self_test_tries,
            range_bits=args.self_test_range_bits,
        )
        if not ok:
            sys.exit(2)
        if args.self_test_only:
            return

    upub = pub2upub(args.pubkey.strip())
    st_hex = ctypes.create_string_buffer(66)
    en_hex = ctypes.create_string_buffer(66)
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(upub)
    last_log = time.time()
    run_count = 0
    run_ema = None
    warned_slowdown = False
    gc.disable()

    print(f"[+] Starting FAST CPU Kangaroo")
    print(f"[+] Threads: {ncore}, DP: {args.dp}, MaxStep: {args.mx}")
    print(f"[+] Range: {hex(a)} : {hex(b)}")
    print(f"[+] Range Size: ~2^{(b-a).bit_length()} keys")
    print(f"[+] Reinit every: {args.reinit_every} run(s)")
    if args.chunk_bits is not None:
        print(f"[+] Chunk mode: 2^{args.chunk_bits} keys per run")
    if args.cooldown > 0:
        print(f"[+] Cooldown: {args.cooldown:.3f}s between runs")

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    while True:
        for chunk_start, chunk_end in iter_chunks(a, b, args.chunk_bits):
            run_count += 1
            if run_count % args.reinit_every == 0:
                try:
                    ice.init_kangaroo_lib()
                except Exception:
                    pass

            st_hex.value = f"{chunk_start:x}".encode()
            en_hex.value = f"{chunk_end:x}".encode()
            ctypes.memset(res, 0, 32)

            t0 = time.time()
            ice.run_cpu_kangaroo(st_hex, en_hex, args.dp, ncore, args.mx, res, upub_buf)
            run_s = time.time() - t0
            run_ema = run_s if run_ema is None else (0.90 * run_ema + 0.10 * run_s)

            if (run_ema is not None and run_s > (run_ema * 2.5)) and not warned_slowdown:
                warned_slowdown = True
                print("\n[!] Notice: run time increased sharply. This is usually native-state growth or CPU thermal throttling.")

            pvk_found = bytes(res[:32])
            if int.from_bytes(pvk_found, "big") != 0:
                print("\n============== KEY FOUND ==============")
                print("Private Key: 0x" + pvk_found.hex())
                with open("KEYFOUND.txt", "a") as fw:
                    fw.write(f"Private Key: 0x{pvk_found.hex()}\n")
                return

            now = time.time()
            if now - last_log >= args.hb:
                if args.chunk_bits is None:
                    range_txt = f"{hex(a)}:{hex(b)}"
                else:
                    range_txt = f"{hex(chunk_start)}:{hex(chunk_end)}"
                print(
                    f"\r[+] Searching... runs={run_count} last={run_s:.2f}s ema={run_ema:.2f}s range={range_txt}",
                    end="",
                    flush=True
                )
                last_log = now
            if args.cooldown > 0:
                time.sleep(args.cooldown)

if __name__ == "__main__":
    main()
