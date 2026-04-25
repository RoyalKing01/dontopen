import base58
import hashlib
import ecdsa
import random
import multiprocessing
from numba import jit
import time
import logging
from datetime import datetime

# Configuration
target_address = "1PfNh5fRcE9JKDmicD2Rh3pexGwce1LqyU"
partial_wif = "K" + "___________" + "5bCRZhiS5sEGMpmcRZdpAhmWLRfMmutGmPHtjVob"  # 52 chars, compressed
unknown_positions = list(range(1, 12))  # Positions 1-11 (0-based, after K/L)
base58_chars = list('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz')
num_processes = multiprocessing.cpu_count()
keys_per_batch = 100000  # Large batch for speed
log_file = "btc_puzzle.log"
found_file = "found_wif.txt"
speed_report_interval = 500000  # Report speed every 500k keys

# Setup logging
logging.basicConfig(filename=log_file, level=logging.INFO, format='%(asctime)s - %(message)s')

# Optimized hash160 (Numba JIT)
@jit(nopython=True)
def hash160(pubkey_bytes):
    sha256 = hashlib.sha256(pubkey_bytes).digest()
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256)
    return ripemd160.digest()

# WIF-to-address conversion
def wif_to_address(wif):
    try:
        decoded = base58.b58decode_check(wif)
        if len(decoded) != 33 or decoded[-1] != 0x01:  # Compressed key check
            return None
        raw_key = decoded[1:-1]
        sk = ecdsa.SigningKey.from_string(raw_key, curve=ecdsa.SECP256k1)
        vk = sk.get_verifying_key()
        pubkey = b'\x02' + vk.to_string()[:32] if vk.to_string()[63] % 2 == 0 else b'\x03' + vk.to_string()[:32]
        h160 = hash160(pubkey)
        address = base58.b58encode_check(b'\x00' + h160).decode()
        return address
    except:
        return None

# Generate random WIF candidate
def generate_random_wif(partial, positions, charset):
    wif_list = list(partial)
    for pos in positions:
        wif_list[pos] = random.choice(charset)
    return ''.join(wif_list)

# Worker function
def worker_process(start_char, partial, positions, charset, target, keys_per_batch, result_queue, stop_event):
    partial = start_char + partial[1:]
    count = 0
    start_time = time.time()

    while not stop_event.is_set():
        candidates = [generate_random_wif(partial, positions, charset) for _ in range(keys_per_batch)]
        for wif in candidates:
            count += 1
            address = wif_to_address(wif)
            if address == target:
                # Save to file
                with open(found_file, 'a') as f:
                    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    f.write(f"[{timestamp}] Found WIF: {wif} for address: {target}\n")
                result_queue.put((wif, True))
                stop_event.set()
                logging.info(f"FOUND! WIF: {wif} saved to {found_file}")
                return
            if count % speed_report_interval == 0:
                elapsed = time.time() - start_time
                rate = count / elapsed if elapsed > 0 else 0
                msg = f"Process {start_char}: {count} keys checked, {rate:.2f} keys/sec"
                print(msg)
                logging.info(msg)
        if not result_queue.empty():
            _, is_solution = result_queue.get()
            if is_solution:
                stop_event.set()
                return

def main():
    print(f"Starting brute-force for address: {target_address}")
    print(f"Partial WIF: {partial_wif} (11 unknowns)")
    print(f"Using {num_processes} CPU cores, random mode")
    print(f"Found keys will be saved to: {found_file}")
    print(f"Progress logged to: {log_file}")
    logging.info(f"Started: Target {target_address}, {num_processes} cores")

    # Multiprocessing setup
    manager = multiprocessing.Manager()
    result_queue = manager.Queue()
    stop_event = manager.Event()
    processes = []

    # Start processes for K and L
    for start_char in ['K', 'L']:
        p = multiprocessing.Process(
            target=worker_process,
            args=(start_char, partial_wif, unknown_positions, base58_chars, target_address, keys_per_batch, result_queue, stop_event)
        )
        processes.append(p)
        p.start()

    # Monitor results and estimate total speed
    found = False
    total_keys_checked = 0
    start_time = time.time()
    while not found:
        if not result_queue.empty():
            result, is_solution = result_queue.get()
            if is_solution:
                print(f"\n*** FOUND! Private key WIF: {result} saved to {found_file} ***")
                logging.info(f"*** FOUND! Private key WIF: {result} saved to {found_file} ***")
                found = True
                stop_event.set()
            else:
                print(result)
                # Parse keys checked from result
                try:
                    keys = int(result.split(':')[1].split('keys')[0].strip())
                    total_keys_checked += keys
                    elapsed = time.time() - start_time
                    total_rate = total_keys_checked / elapsed if elapsed > 0 else 0
                    print(f"Total: ~{total_rate:.2f} keys/sec across {num_processes} processes")
                except:
                    pass
        time.sleep(1)

    # Cleanup
    for p in processes:
        p.join()
    print(f"Done. Check {found_file} for results and {log_file} for progress.")

if __name__ == '__main__':
    main()