import argparse
import ctypes
import os
import platform
import signal
import sys
import random
from ecdsa import SECP256k1

###############################################################################
# Argument Parser
parser = argparse.ArgumentParser(
    description='CPU Kangaroo Algorithm - Full Random Mode (Stable Seed)',
)
parser.version = '2025-08-12-STABLE'
parser.add_argument("-p", "--pubkey", help="Public Key hex (compressed/uncompressed)", required=True)
parser.add_argument("-keyspace", help="Keyspace Range (hex) min:max. Default = full curve order")
parser.add_argument("-ncore", help="Number of CPU cores (default = Total-1)", type=int)
parser.add_argument("-dp", help="Distance parameter (default=12)", type=int, default=12)
parser.add_argument("-mx", help="Max step size (default=9)", type=int, default=9)
parser.add_argument("-seed", help="Stable random seed (default=1337)", type=int, default=1337)

if len(sys.argv) == 1:
    parser.print_help()
    sys.exit(1)

args = parser.parse_args()

###############################################################################
# Defaults
keyspace_str = args.keyspace if args.keyspace else '1:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140'
ncore = args.ncore if args.ncore else (os.cpu_count() - 1)
public_key = args.pubkey.strip()

a_hex, b_hex = keyspace_str.split(':')
a = int(a_hex, 16)
b = int(b_hex, 16)

dp = args.dp
mx = args.mx
STABLE_SEED = args.seed

###############################################################################
# Load Kangaroo Library
if platform.system().lower().startswith('win'):
    pathdll = os.path.realpath('Kangaroo_CPU.dll')
elif platform.system().lower().startswith('lin'):
    pathdll = os.path.realpath('Kangaroo_CPU.so')
else:
    print('[-] Unsupported platform. Only Windows and Linux supported.')
    sys.exit()

if not os.path.exists(pathdll):
    print(f'[-] Kangaroo library not found: {pathdll}')
    sys.exit()

ice = ctypes.CDLL(pathdll)

# Set argument types for the native function
ice.run_cpu_kangaroo.argtypes = [
    ctypes.c_char_p, ctypes.c_char_p,
    ctypes.c_int, ctypes.c_int, ctypes.c_int,
    ctypes.c_char_p, ctypes.c_char_p
]

# If your DLL has seeding support, use it
if hasattr(ice, "init_kangaroo_lib_with_seed"):
    ice.init_kangaroo_lib_with_seed(ctypes.c_uint64(STABLE_SEED))
else:
    ice.init_kangaroo_lib()

###############################################################################
# Public Key Conversion
def decompress_pubkey(pub_hex):
    """Decompress compressed secp256k1 public key into 65-byte uncompressed format."""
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

###############################################################################
# Stable Jump Generator for Debug (Python-side)
rng = random.Random(STABLE_SEED)

def stable_jump_size():
    # Returns a stable pseudorandom jump size
    return rng.randint(1, mx) + dp

###############################################################################
# Signal Handler
def handler(signal_received, frame):
    print('\n[+] SIGINT detected. Exiting...')
    sys.exit(0)

signal.signal(signal.SIGINT, handler)

###############################################################################
# Kangaroo Runner
def run_cpu_kangaroo(start_range_int, end_range_int, dp, ncpu, mx, upub_bytes):
    st_hex = ctypes.create_string_buffer(f"{start_range_int:x}".encode('utf-8'))
    en_hex = ctypes.create_string_buffer(f"{end_range_int:x}".encode('utf-8'))
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(upub_bytes)

    # DLL call
    ice.run_cpu_kangaroo(st_hex, en_hex, dp, ncpu, mx, res, upub_buf)
    return res.raw

###############################################################################
# Main Logic
print(f'[+] CPU Kangaroo - Stable Seed Mode. Version [{parser.version}]')
print('[+] Target PubKey:', public_key)
print(f'[+] Using Threads: {ncore} | DP: {dp} | MaxStep: {mx} | Seed: {STABLE_SEED}')
print(f'[+] Keyspace: {hex(a)} : {hex(b)}')

upub = pub2upub(public_key)

while True:
    print(f'\r[+] Searching full range with stable jumps... ', end='', flush=True)
    pvk_found = run_cpu_kangaroo(a, b, dp, ncore, mx, upub)

    if int.from_bytes(pvk_found, 'big') != 0:
        print('\n============== KEY FOUND ==============')
        print('Private Key: 0x' + pvk_found.hex())
        print('========================================')
        with open('KEYFOUND.txt', 'a', buffering=1) as fw:
            fw.write('Private Key: 0x' + pvk_found.hex() + '\n')
        break

print('\n[+] Program Finished')
