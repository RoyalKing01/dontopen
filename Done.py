import hashlib
import binascii
from ecdsa import SigningKey, SECP256k1
from multiprocessing import Pool, cpu_count
import logging
from tqdm import tqdm

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

keyspace_start = int('200000000000000000000000000000000', 16)
keyspace_end = int('3ffffffffffffffffffffffffffffffff', 16)
public_key_hex = '03633cbe3ec02b9401c5effa144c5b4d22f87940259634858fc7e59b1c09937852'
target_address = '1Fo65aKq8s8iquMt6weF1rku1moWVEd5Ua'
curve = SECP256k1

def pubkey_to_address(pubkey_hex):
    pubkey_bytes = binascii.unhexlify(pubkey_hex)
    sha256 = hashlib.sha256(pubkey_bytes).digest()
    ripemd160 = hashlib.new('ripemd160', sha256).digest()
    network_byte = b'\x00' + ripemd160
    checksum = hashlib.sha256(hashlib.sha256(network_byte).digest()).digest()[:4]
    address = network_byte + checksum
    return binascii.hexlify(address).decode('utf-8')

def search_range(key_range):
    keyspace_start, keyspace_end = key_range
    logging.info(f'Searching range: {hex(keyspace_start)} to {hex(keyspace_end)}')
    
    chunk_size = 1000000
    for chunk_start in range(keyspace_start, keyspace_end, chunk_size):
        chunk_end = min(chunk_start + chunk_size, keyspace_end)
        for private_key in tqdm(range(chunk_start, chunk_end), desc=f"Range {hex(chunk_start)}-{hex(chunk_end)}", leave=False):
            sk = SigningKey.from_secret_exponent(private_key, curve=curve)
            vk = sk.get_verifying_key()
            pubkey_bytes = b'\x03' + vk.to_string()[:32]  # Compressed format
            pubkey_hex = binascii.hexlify(pubkey_bytes).decode('utf-8')
            address = pubkey_to_address(pubkey_hex)
            if address == target_address:
                logging.info(f'Private key found: {hex(private_key)}')
                return private_key
    logging.info(f'Private key not found in the range: {hex(keyspace_start)} to {hex(keyspace_end)}')
    return None

def split_keyspace(start, end, chunks):
    step = (end - start) // chunks
    ranges = [(start + i * step, start + (i + 1) * step) for i in range(chunks)]
    ranges[-1] = (ranges[-1][0], end)
    return ranges

def main():
    chunks = cpu_count()
    key_ranges = split_keyspace(keyspace_start, keyspace_end, chunks)
    
    with Pool(chunks) as pool:
        results = pool.map(search_range, key_ranges)
        
    for result in results:
        if result is not None:
            logging.info(f'Success! The private key is: {hex(result)}')
            return
    
    logging.info('Search completed without finding the private key.')

if __name__ == '__main__':
    main()
