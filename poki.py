# pollard_kangaroo_multi_toy.py
# Multi-worker toy Pollard-Kangaroo simulation for testing orchestration & throughput.
# SAFE: uses a tiny elliptic curve and toy keyspace only.

import time
import multiprocessing as mp
from random import randint, seed
from collections import namedtuple

seed(1)

# ---- Toy elliptic curve (same as before) ----
p = 9739
a = 497
b = 1768

Point = namedtuple("Point", "x y")
O = Point(None, None)

def is_on_curve(P):
    if P == O:
        return True
    return (P.y * P.y - (P.x * P.x * P.x + a * P.x + b)) % p == 0

def inv_mod(x, m):
    return pow(x, m-2, m)

def point_add(P, Q):
    if P == O: return Q
    if Q == O: return P
    if P.x == Q.x and (P.y + Q.y) % p == 0:
        return O
    if P != Q:
        lam = ((Q.y - P.y) * inv_mod(Q.x - P.x, p)) % p
    else:
        lam = ((3 * P.x * P.x + a) * inv_mod(2 * P.y, p)) % p
    xr = (lam * lam - P.x - Q.x) % p
    yr = (lam * (P.x - xr) - P.y) % p
    return Point(xr, yr)

def scalar_mul(k, P):
    if k % N == 0 or P == O:
        return O
    if k < 0:
        return scalar_mul(-k, Point(P.x, (-P.y) % p))
    result = O
    addend = P
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result

# ---- choose base point G and compute its order N ----
G = Point(1804, 5368)

def compute_order(P):
    Q = P
    for i in range(1, 20000):
        if Q == O:
            return i
        Q = point_add(Q, P)
    return None

N = compute_order(G)

# ---- Configurable simulation parameters ----
WORKERS = 4            # number of wild walker processes
TAME_WALKS = 800       # number of tame distinguished points to precompute
WILD_ATTEMPTS = 4000   # number of wild walk attempts per worker before reporting no collision
STEP_COUNT = 16        # step table size
DP_MASK_BITS = 6       # DP frequency ~ 1/2^DP_MASK_BITS; tune this
L = 0                  # search interval lower bound
U = 4095               # search interval upper bound (toy). Increase to model larger work.

print(f"Toy curve order N = {N}")
print(f"Simulation params: WORKERS={WORKERS}, TAME_WALKS={TAME_WALKS}, "
      f"WILD_ATTEMPTS={WILD_ATTEMPTS}, DP_MASK_BITS={DP_MASK_BITS}, interval [{L},{U}]")

# ---- Create secret x in [L, U] and public point P_pub ----
secret_x = randint(L, U)
P_pub = scalar_mul(secret_x, G)
assert is_on_curve(P_pub)
print("Secret x (hidden):", secret_x)

# ---- Build step table and precomputed points ----
steps = [i+1 for i in range(STEP_COUNT)]
precomp = [scalar_mul(s, G) for s in steps]

def f(P):
    if P == O:
        return 0
    return P.x % STEP_COUNT

# Distinguished predicate using DP_MASK_BITS (lower bits zero -> rare)
DP_MASK = (1 << DP_MASK_BITS) - 1
def is_distinguished(P):
    if P == O:
        return True
    return (P.x & DP_MASK) == 0

# ---- Tame walk function (used by coordinator to populate DP table) ----
def tame_walk_once():
    cur = scalar_mul(U, G)
    acc = U
    steps_done = 0
    while True:
        j = f(cur)
        cur = point_add(cur, precomp[j])
        acc += steps[j]
        steps_done += 1
        if is_distinguished(cur):
            return (cur, acc, steps_done)

# ---- Worker functions ----
def worker_process(worker_id, P_pub, precomp, steps, dp_queue, stat_queue, stop_event):
    # Each worker runs wild walks and emits distinguished points to coordinator via dp_queue
    local_ops = 0
    t_start = time.time()
    for attempt in range(WILD_ATTEMPTS):
        cur = P_pub
        acc = 0
        local_steps = 0
        while True:
            j = f(cur)
            cur = point_add(cur, precomp[j])
            acc += steps[j]
            local_ops += 1
            local_steps += 1
            if is_distinguished(cur) or local_steps > 100000:
                # emit DP (point serialized as tuple) and accumulator
                dp_queue.put((worker_id, (cur.x, cur.y), acc))
                break
        # periodic check if stop_event set
        if stop_event.is_set():
            break
    t_end = time.time()
    stat_queue.put((worker_id, local_ops, t_end - t_start))
    # worker exits

def coordinator_process(dp_queue, DP_store, stop_event, found_queue):
    # Pre-populate DP_store with tame DPs
    total_tame = 0
    while total_tame < TAME_WALKS:
        pt, acc, steps_done = tame_walk_once()
        DP_store[(pt.x, pt.y)] = acc
        total_tame += 1
    print(f"[Coordinator] Precomputed {total_tame} tame DPs.")

    # Now accept DPs from workers and check collisions
    while not stop_event.is_set():
        try:
            wid, pt_tuple, acc_w = dp_queue.get(timeout=1.0)
        except Exception:
            continue
        if pt_tuple in DP_store:
            acc_t = DP_store[pt_tuple]
            candidate_x = acc_t - acc_w
            candidate_x_mod = candidate_x % N
            if scalar_mul(candidate_x_mod, G) == P_pub:
                found_queue.put(("FOUND", candidate_x_mod, wid))
                stop_event.set()
                return
            else:
                # false collision (unlikely in toy but possible)
                pass
        else:
            # optional: store wild DP too for later analysis (not necessary for kangaroo)
            # To simulate more realistic environment, we can store some wild DPs
            DP_store[pt_tuple] = acc_w
    return

if __name__ == "__main__":
    manager = mp.Manager()
    dp_queue = manager.Queue(maxsize=10000)
    stat_queue = manager.Queue()
    found_queue = manager.Queue()
    DP_store = manager.dict()
    stop_event = manager.Event()

    # start coordinator
    coord = mp.Process(target=coordinator_process, args=(dp_queue, DP_store, stop_event, found_queue))
    coord.start()
    # give coordinator a moment to precompute tame DPs
    time.sleep(0.5)

    # start workers
    workers = []
    for wid in range(WORKERS):
        p = mp.Process(target=worker_process, args=(wid, P_pub, precomp, steps, dp_queue, stat_queue, stop_event))
        p.start()
        workers.append(p)

    # monitor progress
    try:
        t0 = time.time()
        while True:
            if not found_queue.empty():
                msg = found_queue.get()
                print("[Main] Found result:", msg)
                break
            alive = any(p.is_alive() for p in workers)
            if not alive:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        stop_event.set()

    # wait for workers to finish
    for p in workers:
        p.join(timeout=1.0)
    # signal coordinator to stop
    stop_event.set()
    coord.join(timeout=1.0)

    # collect stats
    total_ops = 0
    total_time = 0.0
    while not stat_queue.empty():
        wid, ops, sec = stat_queue.get()
        print(f"[Stats] Worker {wid} ops={ops} sec={sec:.2f} -> {ops / sec if sec>0 else 0:.2f} ops/sec")
        total_ops += ops
        total_time = max(total_time, sec)

    t1 = time.time()
    elapsed = t1 - t0
    print(f"[Summary] total_ops={total_ops} elapsed={elapsed:.2f}s approx_ops_per_sec={total_ops/elapsed if elapsed>0 else 0:.2f}")

    if not found_queue.empty():
        # already printed above
        pass
    else:
        print("[Result] No solution found in this run. (Increase TAME_WALKS / WILD_ATTEMPTS or tune DP_MASK_BITS)")

