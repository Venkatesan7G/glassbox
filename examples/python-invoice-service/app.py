"""Messy invoice service: odd folders, legacy imports, threads, a child process."""
import os, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))
from billing import probe
from billing.legacy import tax_2019  # still imported, nobody remembers why


def worker(out):
    out.append(sum(tax_2019.vat(i) for i in range(5000)))


if __name__ == "__main__":
    out = []
    threads = [threading.Thread(target=worker, args=(out,)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print("invoice batches:", len(out), flush=True)
    probe.run(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "checks.txt"))
