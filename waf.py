import hashlib
import ecdsa
import os
import base58
from multiprocessing import Pool, cpu_count

# ========= CONFIGURATION =========
target_address = '1Pie8JkxBT6MGPz9Nvi3fsPkr2D8q3GBc1'  # Replace with actual Bitcoin address
save_file = 'private_key.txt'
state_file = 'state.txt'
start = int("1000", 16)
end = int("1fff", 16)
batch_size = 1000  # Small batch for small keyspace

# ========= ADDRESS DERIVATION =========
def generate_address(private_key_bytes):
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=ecdsa.SECP256k1)
    vk = sk.verifying_key
    pubkey = vk.to_string()
    prefix = b'\x02' if pubkey[-1] % 2 == 0 else b'\x03'
    compressed_pubkey = prefix + pubkey[:32]

    sha256 = hashlib.sha256(compressed_pubkey).digest()
    ripemd160 = hashlib.new('ripemd160', sha256).digest()
    payload = b'\x00' + ripemd160  # P2PKH mainnet prefix
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    full = payload + checksum

    return base58.b58encode(full).decode()

# ========= STATE MANAGEMENT =========
def save_state(last_key):
    with open(state_file, 'w') as f:
        f.write(str(last_key))

def load_state():
    if os.path.exists(state_file):
        with open(state_file, 'r') as f:
            return int(f.read().strip())
    return start

# ========= KEY CHECKER =========
def check_private_key(k):
    pvk_bytes = k.to_bytes(32, 'big')
    address = generate_address(pvk_bytes)
    print(f"Checking: {hex(k)[2:].rjust(64, '0')} → {address}")
    if address == target_address:
        with open(save_file, 'w') as f:
            f.write(hex(k)[2:].rjust(64, '0'))
        print(f"\n✅ MATCH FOUND!\nPrivate Key: {hex(k)[2:].rjust(64, '0')}\nAddress: {address}")
        return k
    return None

# ========= MAIN =========
if __name__ == "__main__":
    last_checked = load_state()
    found = None

    with Pool(cpu_count()) as pool:
        for i in range(last_checked, end, batch_size):
            keys = list(range(i, min(i + batch_size, end)))
            results = pool.map(check_private_key, keys)
            matches = [r for r in results if r is not None]
            if matches:
                found = matches[0]
                break
            save_state(i + batch_size)
            print(f"[+] Scanned up to: {hex(i + batch_size)}")

        pool.close()
        pool.join()

    if not found:
        print("\n❌ No match found in the specified range.")
