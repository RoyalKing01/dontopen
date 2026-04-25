import argparse
import ctypes
import os
import platform
import signal
import sys
import time
import multiprocessing
import gc

from ecdsa import SECP256k1

# ========= Utility: Public Key Handling =========
def decompress_pubkey(pub_hex: str) -> bytes:
    """Decompress compressed secp256k1 public key into uncompressed bytes (0x04 || x || y)."""
    pub_hex = pub_hex.lower()
    prefix = int(pub_hex[:2], 16)
    x = int(pub_hex[2:], 16)
    curve = SECP256k1.curve
    p = curve.p()
    alpha = (pow(x, 3, p) + 7) % p
    beta = pow(alpha, (p + 1) // 4, p)
    y = beta if (beta % 2 == (prefix % 2)) else p - beta
    return bytes.fromhex('04' + format(x, '064x') + format(y, '064x'))

def pub2upub(pub_hex: str) -> bytes:
    pub_hex = pub_hex.strip().lower()
    if pub_hex.startswith('04') and len(pub_hex) == 130:
        return bytes.fromhex(pub_hex)
    elif (pub_hex.startswith('02') or pub_hex.startswith('03')) and len(pub_hex) == 66:
        return decompress_pubkey(pub_hex)
    else:
        raise ValueError("Invalid public key format (expect 33-byte compressed or 65-byte uncompressed hex)")

# ========= System Tuning (best effort, cross-platform) =========
def set_high_priority():
    try:
        if platform.system().lower().startswith("win"):
            # HIGH_PRIORITY_CLASS = 0x00000080, REALTIME_PRIORITY_CLASS = 0x00000100 (avoid realtime)
            HIGH_PRIORITY_CLASS = 0x00000080
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.GetCurrentProcess()
            kernel32.SetPriorityClass(handle, HIGH_PRIORITY_CLASS)
        else:
            # Negative nice => higher priority; may require privileges
            os.nice(-5)
    except Exception:
        pass  # best effort only

def set_cpu_affinity(ncore: int, physical_only: bool):
    try:
        if platform.system().lower().startswith("win"):
            # Pin to first n cores via a bitmask
            mask = 0
            # If physical_only requested, approximate by using every other logical CPU
            cpu_count = os.cpu_count() or 1
            step = 2 if physical_only else 1
            used = 0
            for i in range(0, cpu_count, step):
                mask |= (1 << i)
                used += 1
                if used >= ncore:
                    break
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.GetCurrentProcess()
            kernel32.SetProcessAffinityMask(handle, ctypes.c_size_t(mask))
        elif hasattr(os, "sched_setaffinity"):
            cpu_count = os.cpu_count() or 1
            cpus = list(range(0, cpu_count, 2)) if physical_only else list(range(cpu_count))
            cpus = cpus[:ncore]
            if cpus:
                os.sched_setaffinity(0, set(cpus))
    except Exception:
        pass  # best effort only

def lock_memory(enable: bool):
    if not enable:
        return
    try:
        if platform.system().lower().startswith("win"):
            # Windows has VirtualLock but requires privileges and per-region locking. Skip.
            return
        # POSIX mlockall
        libc = ctypes.CDLL("libc.so.6") if platform.system().lower() == "linux" else ctypes.CDLL("libc.dylib")
        MCL_CURRENT = 1
        MCL_FUTURE = 2
        libc.mlockall(MCL_CURRENT | MCL_FUTURE)
    except Exception:
        pass  # may need privileges; ignore if it fails

# ========= Core Runner =========
def bind_lib():
    if platform.system().lower().startswith("win"):
        pathdll = os.path.realpath("Kangaroo_CPU.dll")
    else:
        pathdll = os.path.realpath("Kangaroo_CPU.so")
    if not os.path.exists(pathdll):
        print(f"[-] Missing {pathdll}")
        sys.exit(1)

    ice = ctypes.CDLL(pathdll)
    # C signature we expect: void run_cpu_kangaroo(char* start_hex, char* end_hex, int dp, int ncpu, int mx, char* out32, char* upub65)
    ice.run_cpu_kangaroo.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_char_p, ctypes.c_char_p
    ]
    ice.run_cpu_kangaroo.restype = None  # important: avoid ctypes guessing an int

    # If the library exposes an init, call it if present
    try:
        ice.init_kangaroo_lib.restype = None
        ice.init_kangaroo_lib()
    except AttributeError:
        pass

    return ice

def main():
    parser = argparse.ArgumentParser(description="Fast CPU Kangaroo (stabilized)", epilog="Optimized for sustained throughput")
    parser.add_argument("-p", "--pubkey", required=True, help="Public key in hex format")
    parser.add_argument("-keyspace", required=True, help="Key range hex min:max (e.g., 0xA:0xB)")
    parser.add_argument("-ncore", type=int, help="Number of CPU cores to use (default: physical or all-1)")
    parser.add_argument("-dp", type=int, default=12, help="Distinguished point size (default=12)")
    parser.add_argument("-mx", type=int, default=9, help="Max step size (default=9)")
    parser.add_argument("--physical", action="store_true", help="Use only physical cores (skip hyperthreads)")
    parser.add_argument("--mlock", action="store_true", help="Lock memory to avoid paging (Linux/macOS; may need sudo)")
    parser.add_argument("--hb", type=float, default=5.0, help="Heartbeat print interval in seconds (default 5)")
    args = parser.parse_args()

    # Parse range
    start_hex, end_hex = args.keyspace.split(":")
    a = int(start_hex, 16)
    b = int(end_hex, 16)
    if b <= a:
        print("[-] Invalid keyspace: end must be > start")
        sys.exit(1)

    # Choose core count
    logical = multiprocessing.cpu_count() or 1
    default_cores = max(1, logical - 1)
    ncore = args.ncore if args.ncore else default_cores

    # System tuning (best effort)
    set_high_priority()
    set_cpu_affinity(ncore, physical_only=args.physical)
    lock_memory(args.mlock)
    gc.disable()  # Python GC is irrelevant here; disable to avoid rare pauses

    ice = bind_lib()
    upub = pub2upub(args.pubkey)

    # Pre-create and reuse buffers to avoid per-iteration allocations
    st_hex = ctypes.create_string_buffer(f"{a:x}".encode())
    en_hex = ctypes.create_string_buffer(f"{b:x}".encode())
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(upub)

    # CTRL+C handling
    stop = {"flag": False}
    def _sigint(_s, _f):
        stop["flag"] = True
    signal.signal(signal.SIGINT, _sigint)

    # Announce
    print(f"[+] FAST CPU Kangaroo (stabilized)")
    print(f"[+] Threads: {ncore}  | DP: {args.dp}  | MaxStep: {args.mx}")
    print(f"[+] Range: {hex(a)} : {hex(b)}  (~2^{(b-a).bit_length()} keys)")
    if args.physical: print("[+] Affinity: physical cores only (HT avoided)")
    if args.mlock:    print("[+] Memory: mlock enabled (best effort)")

    last_hb = 0.0
    t0 = time.time()

    # Main loop: call into the library; it should run a chunk each call
    while not stop["flag"]:
        # Zero the result buffer to be safe
        ctypes.memset(res, 0, 32)

        # Run one chunk
        ice.run_cpu_kangaroo(st_hex, en_hex, int(args.dp), int(ncore), int(args.mx), res, upub_buf)

        # Check result
        pvk_int = int.from_bytes(res.raw, "big")
        if pvk_int != 0:
            elapsed = time.time() - t0
            print("\n============== KEY FOUND ==============")
            print(f"Private Key: 0x{pvk_int:x}")
            print(f"[+] Elapsed: {elapsed:.2f}s")
            with open("KEYFOUND.txt", "a", buffering=1) as fw:
                fw.write(f"Private Key: 0x{pvk_int:x}\n")
            break

        # Heartbeat (low-frequency print avoids I/O stalls)
        now = time.time()
        if now - last_hb >= args.hb:
            elapsed = now - t0
            # If DLL exposes counters in future, print them here
            print(f"\r[+] Searching... elapsed {elapsed:.1f}s", end="", flush=True)
            last_hb = now

    print("\n[+] Stopped." if stop["flag"] else "")

if __name__ == "__main__":
    main()
