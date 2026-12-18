"""Run STACK-001 with files and the existing BCP SQLite journal on disk."""
import argparse
import json
from pathlib import Path
import platform
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exercise import A, B, Lab, check
from transfer import CHUNK


class DiskLab(Lab):
    program = Path(__file__).with_name("disk_actor.py").resolve()


def run(source, size, compact):
    with DiskLab() as lab:
        record = lab.exercise(source, size, compact)
        parts = (size+CHUNK-1)//CHUNK
        sender = lab.ask(source, "inspect")
        receiver = lab.ask(record["destination_nft"], "inspect")
        # A request was saved before the final policy rejection. There
        # must be no delivery or success receipt for this extra probe.
        check((sender["requests"], sender["deliveries"], sender["receipts"], sender["completed"])
              == (parts+1, 0, parts, parts), "sender journal")
        check((receiver["requests"], receiver["deliveries"], receiver["receipts"], receiver["completed"])
              == (0, parts, 0, 0), "receiver journal")
        return dict(record, sender=sender, receiver=receiver, sqlite=sqlite3.sqlite_version,
                    python=platform.python_version(), system=platform.system(), machine=platform.machine(),
                    scope="local pipes, disk endpoints, synthetic state and clock")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bytes", type=int, default=8193)
    parser.add_argument("--compact", action="store_true")
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(B if args.reverse else A, args.bytes, args.compact), indent=2))
