import argparse
import ctypes
import time
import gc
import os

SAVE_FILE = "progress.txt"

# ========= Save / Resume =========
def save_progress(value):
    with open(SAVE_FILE, "w") as f:
        f.write(hex(value))

def load_progress(default_start):
    if os.path.exists(SAVE_FILE):
        with open(SAVE_FILE, "r") as f:
            return int(f.read().strip(), 16)
    return default_start

# ========= Chunk =========
def iter_chunks(start, end, size):
    cur = start
    while cur < end:
        nxt = min(cur + size, end)
        yield cur, nxt
        cur = nxt

# ========= MAIN =========
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--pubkey", required=True)
    parser.add_argument("-keyspace", required=True)
    parser.add_argument("-ncore", type=int, default=4)
    parser.add_argument("-dp", type=int, default=20)
    parser.add_argument("-mx", type=int, default=2)
    args = parser.parse_args()

    start_hex, end_hex = args.keyspace.split(":")
    start_range = int(start_hex, 16)
    end_range = int(end_hex, 16)

    # 🔁 resume support
    start_range = load_progress(start_range)

    print(f"[+] Starting from: {hex(start_range)}")

    # load library
    ice = ctypes.CDLL("./kangaroo.so")

    # define function signature (IMPORTANT)
    ice.run_cpu_kangaroo.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_void_p
    ]

    # disable GC
    gc.disable()

    # buffers (reused)
    st = ctypes.create_string_buffer(66)
    en = ctypes.create_string_buffer(66)
    res = (ctypes.c_ubyte * 32)()
    pub = ctypes.create_string_buffer(bytes.fromhex(args.pubkey))

    CHUNK = 1 << 20
    counter = 0
    last = time.time()

    print("[+] Running...")

    while True:
        for s, e in iter_chunks(start_range, end_range, CHUNK):

            st.value = format(s, 'x').encode()
            en.value = format(e, 'x').encode()

            # clear result
            for i in range(32):
                res[i] = 0

            ice.run_cpu_kangaroo(
                st, en,
                args.dp,
                args.ncore,
                args.mx,
                res,
                pub
            )

            # ✅ FIXED (no extra allocation)
            found = int.from_bytes(res, "big")

            if found != 0:
                print(f"\n🔥 FOUND: {hex(found)}")
                return

            counter += 1

            # 💾 SAVE progress
            if counter % 50 == 0:
                save_progress(e)

            # 🔁 HARD RESET (prevents slowdown)
            if counter % 1500 == 0:
                try:
                    ice.init_kangaroo_lib()
                except:
                    pass

            # 🧹 controlled GC
            if counter % 10000 == 0:
                gc.collect()

            # ⚡ speed monitor
            if counter % 1000 == 0:
                now = time.time()
                speed = 1000 / (now - last)
                print(f"\rSpeed: {speed:.2f} ops/sec | {hex(e)}", end="")
                last = now


if __name__ == "__main__":
    main()