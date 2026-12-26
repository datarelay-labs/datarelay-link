#!/usr/bin/env python3
"""The management service gives freed memory to the next worker instead of keeping it once for each.

Every worker thread that writes the nonce store as a whole needs some megabytes for a moment. The C library
gave each thread a memory area of its own, and each area kept that peak: 114 MiB became 186 MiB within an hour
of ordinary load and went on until every worker had had its turn.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKERS = 24
NONCES = 20000

CHILD = '''
import importlib.util, json, sys, threading, time
from pathlib import Path
root, work, workers, nonces = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
sys.path.insert(0, str(root / "lib"))
spec = importlib.util.spec_from_file_location("allocator", root / "server/frp-port-allocator.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
config = work / "config.json"
config.write_text(json.dumps({"registry_file": str(work / "registry.json"), "enrollments_dir": str(work / "enrollments"),
                              "token_file": str(work / "token"), "control_plane_root": str(work)}))
module.atomic_write_json(work / "registry.json", module.empty_registry())
allocator = module.Allocator(str(config))
now = int(time.time())
allocator.save_nonces({"schema_version": 1, "nonces": {
    "%032x:%064x" % (i % 100, i): now + 900 for i in range(nonces)}})
module.make_allocator_server(allocator, "127.0.0.1", 0, None)

def pss():
    return int(next(l.split()[1] for l in open("/proc/self/smaps_rollup") if l.startswith("Pss:")))

turn, done = threading.Semaphore(0), threading.Semaphore(0)
leave = threading.Event()
def worker(number):
    turn.acquire()
    allocator.save_nonces(allocator.expire_nonces(now))  # what a worker does when the journal is full
    done.release()
    leave.wait()  # a worker of the pool stays
threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(workers)]
for thread in threads:
    thread.start()
def one():
    turn.release()
    done.acquire()
for _ in range(4):
    one()
early = pss()
for _ in range(workers - 4):
    one()
print(json.dumps({"early": early, "late": pss()}), flush=True)
import os
os._exit(0)
'''


@unittest.skipUnless(sys.platform == "linux" and Path("/proc/self/smaps_rollup").exists(), "Linux memory counters")
class MemoryRetention(unittest.TestCase):
    def test_workers_share_the_memory_that_they_free(self):
        import json
        with tempfile.TemporaryDirectory() as work:
            env = {k: v for k, v in os.environ.items() if not k.startswith(("MALLOC_", "DRLINK_", "FRP_"))}
            done = subprocess.run([sys.executable, "-B", "-c", CHILD, str(ROOT), work, str(WORKERS), str(NONCES)],
                                  env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                                  timeout=180)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        row = json.loads(done.stdout.splitlines()[-1])
        print("PSS KiB after 4 workers %(early)d, after all %(late)d" % row)
        self.assertLess(row["late"] - row["early"], 20480,
                        "memory grows with the number of workers that wrote the store once: %r" % row)


if __name__ == "__main__":
    unittest.main()
