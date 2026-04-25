import argparse
import ctypes
import os
import platform
import signal
import sys

from ecdsa import SECP256k1, SigningKey

###############################################################################
# Argument Parser
parser = argparse.ArgumentParser(
    description='CPU Kangaroo Algorithm - Full Random Mode',
    epilog='Enjoy the program! :) Tips BTC: bc1q39meky2mn5qjq704zz0nnkl0v7kj4uz6r529at'
)
parser.version = '2025-08-07-FULLRANDOM-TRIM'
parser.add_argument("-p", "--pubkey", help="Public Key in hex format (compressed or uncompressed)", required=True)
parser.add_argument("-keyspace", help="Keyspace Range (hex) to search from min:max. Default=1:curve order")
parser.add_argument("-ncore", help="Number of CPU cores to use. Default = Total-1", type=int)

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

###############################################################################
# Load Kangaroo DLL/SO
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
ice.run_cpu_kangaroo.argtypes = [
    ctypes.c_char_p, ctypes.c_char_p,
    ctypes.c_int, ctypes.c_int, ctypes.c_int,
    ctypes.c_char_p, ctypes.c_char_p
]
ice.init_kangaroo_lib()

###############################################################################
# Public Key Handling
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

###############################################################################
# Signal handler
def handler(signal_received, frame):
    print('\n[+] SIGINT detected. Exiting.')
    sys.exit(0)

###############################################################################
# Kangaroo runner
def run_cpu_kangaroo(start_range_int, end_range_int, dp, ncpu, mx, upub_bytes):
    st_hex = ctypes.create_string_buffer(f"{start_range_int:x}".encode('utf-8'))
    en_hex = ctypes.create_string_buffer(f"{end_range_int:x}".encode('utf-8'))
    res = ctypes.create_string_buffer(32)
    upub_buf = ctypes.create_string_buffer(upub_bytes)

    ice.run_cpu_kangaroo(st_hex, en_hex, dp, ncpu, mx, res, upub_buf)
    return res.raw

###############################################################################
# Main Logic
print(f'[+] Starting CPU Kangaroo - Full Random Mode... Version [{parser.version}]')

dp = 20   # DP table size
mx = 12   # Max step size

upub = pub2upub(public_key)

print('[+] Search Mode: FULL RANGE - RANDOM JUMPS')
print('[+] Target PubKey:', upub.hex())
print(f'[+] Using [Threads: {ncore}] [DP size: {dp}] [MaxStep: {mx}]')
print(f'[+] Full Range: {hex(a)} : {hex(b)}')

signal.signal(signal.SIGINT, handler)

while True:
    print(f'\r[+] Searching full range... ', end='', flush=True)
    pvk_found = run_cpu_kangaroo(a, b, dp, ncore, mx, upub)

    key_int = int.from_bytes(pvk_found, 'big')
    if key_int != 0:
        trimmed_key = pvk_found.hex().lstrip('0') or '0'
        print('\n============== KEY FOUND ==============')
        print('Kangaroo FOUND Private Key: 0x' + trimmed_key)

        # Optional: Verify match
        sk = SigningKey.from_secret_exponent(key_int, curve=SECP256k1)
        derived_pub = sk.verifying_key.to_string('uncompressed').hex()
        print('[+] Verifying match:')
        print('[+] Derived PubKey :', derived_pub)
        print('[+] Matches Target  :', 'YES' if derived_pub.lower() == upub.hex() else 'NO')

        with open('KEYFOUND.txt', 'a', buffering=1) as fw:
            fw.write('Kangaroo FOUND Private Key: 0x' + trimmed_key + '\n')
        break

print('\n[+] Program Finished')
