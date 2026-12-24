"""Compile both native workers and test the opt-in sender before a local run."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-014"))
from build14 import compile_workers


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: build15.py NEW_DIRECTORY")
    compile_workers(Path(sys.argv[1]).absolute(), extra_tests=(HERE/"renew_test.go",))
