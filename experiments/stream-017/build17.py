"""Compile the native workers and test renewal and terminal outcomes offline."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-014"))
from build14 import compile_workers


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: build17.py NEW_DIRECTORY")
    compile_workers(Path(sys.argv[1]).absolute(), extra_tests=(
        HERE.parent/"stream-015"/"renew_test.go", HERE.parent/"stream-016"/"unconfirmed_test.go",
        HERE/"bounded_test.go"))
