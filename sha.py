import argparse
import ctypes
import time
import multiprocessing as mp
import gc
import sys
from ecdsa import SECP256k1

# ---------- Pubkey helpers ----------
def decompress_pubkey(pub_hex):
    prefix = int(pub_hex[:2], 16)
    x = int(pub_hex[2:], 16)
    p = SECP256k1.curve.p()
    alpha = (pow(x, 3, p) + 7) % p
    beta = pow(alpha, (p + 1) // 4, p)
    y = beta if (beta % 2 == (prefix % 2)) else p - beta
    return bytes.fromhex('04' + format(x, '064x') + format(y, '064x'))

def pub2upub(pub_hex):
    pub_hex = pub_hex.lower()
    if pub_hex.startswith('04') and len(pub_hex) == 130:
        return bytes.fromhex(pub_hex)
    elif pub_hex.startswith(('02','03')) and len(pub_hex) == 66:
        return decompress_pubkey(pub_hex)
    else:
        raise ValueError("Invalid public key format")

# ---------- Chunking ----------
def iter_chunks(start, end, bits):
    size = 1 << bits
    cur = start
    while cur < end:
        nxt = min(cur + size, end)
        yield cur, nxt
        cur = nxt

# ---------- Worker (isolated process) ----------
def worker_once(lib_path, st_bytes, en_bytes, dp, ncore, mx, pub_bytes, q):
    try:
        ice = ctypes.CDLL(lib_path)

        ice.run_cpu_kangaroo.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_char_p, ctypes.c_char_p
        ]
        ice.run_cpu_kangaroo.restype = None

        # optional init
        try:
            ice.init_kangaroo_lib()
        except Exception:
            pass

        res = ctypes.create_string_buffer(32)

        ice.run_cpu_kangaroo(
            ctypes.c_char_p(st_bytes),
            ctypes.c_char_p(en_bytes),
            int(dp), int(ncore), int(mx),
            res,
            ctypes.c_char_p(pub_bytes)
        )

        found = int.from_bytes(res.raw, "big")
        q.put(found)

    except Exception as e:
        q.put(f"ERR:{e}")

# ---------- Main supervisor ----------
def main():
    parser = argparse.ArgumentParser(description="Stable Kangaroo Runner")
    parser.add_argument("-p", "--pubkey", required=True)
    parser.add_argument("-keyspace", required=True, help="hex_start:hex_end")
    parser.add_argument("-ncore", type=int, default=max(1, mp.cpu_count() - 1))
    parser.add_argument("-dp", type=int, default=18)
    parser.add_argument("-chunk", type=int, default=28)
    parser.add_argument("-mx", type=int, default=0)
    parser.add_argument("-lib", default="./kangaroo.so")  # or kangaroo.dll on Windows
    parser.add_argument("-timeout", type=int, default=60)
    parser.add_argument("--soft-reset-every", type=int, default=20)
    parser.add_argument("--cooldown-every", type=int, default=50)
    parser.add_argument("--cooldown-sec", type=float, default=1.0)
    args = parser.parse_args()

    gc.disable()

    start_hex, end_hex = args.keyspace.split(":")
    start = int(start_hex, 16)
    end = int(end_hex, 16)

    pub_bytes = pub2upub(args.pubkey)

    print(f"[+] Range: {hex(start)} → {hex(end)}")
    print(f"[+] Cores: {args.ncore} | DP: {args.dp} | Chunk: 2^{args.chunk}")

    cycle = 0
    while True:
        cycle += 1
        print(f"\n[+] === Cycle {cycle} ===")

        chunk_idx = 0

        for cstart, cend in iter_chunks(start, end, args.chunk):
            chunk_idx += 1

            st_bytes = f"{cstart:x}".encode()
            en_bytes = f"{cend:x}".encode()

            print(f"[+] Chunk {chunk_idx}: {hex(cstart)} → {hex(cend)}")

            q = mp.Queue()
            p = mp.Process(
                target=worker_once,
                args=(args.lib, st_bytes, en_bytes, args.dp, args.ncore, args.mx, pub_bytes, q)
            )

            t0 = time.time()
            p.start()
            p.join(args.timeout)

            if p.is_alive():
                print("[!] Timeout → restarting chunk")
                p.terminate()
                p.join()
                continue

            dt = time.time() - t0

            if not q.empty():
                out = q.get()
                if isinstance(out, str) and out.startswith("ERR"):
                    print("[!] Worker error:", out)
                    continue

                if out != 0:
                    print(f"\n🔥 FOUND: 0x{out:x}")
                    sys.exit(0)

            print(f"[+] Done in {dt:.2f}s")

            # soft reset hint (inside worker this is fresh anyway)
            if chunk_idx % args.soft_reset_every == 0:
                print("[+] Soft reset point")

            # cooldown to avoid thermal throttling
            if chunk_idx % args.cooldown_every == 0:
                print("[+] Cooling...")
                time.sleep(args.cooldown_sec)

        print("[+] Restarting full scan loop...")

if __name__ == "__main__":
    main()