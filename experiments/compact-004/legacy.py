"""Run the pinned baseline binary with STACK-007 descriptors only."""
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-002"))
from actor import drop_privileges

if __name__ == "__main__":
    drop_privileges()
    binary = "/usr/local/bin/legacy"
    os.execve(binary, [binary, *sys.argv[1:]], {"GOMAXPROCS": "1"})
