"""Drop all capabilities in the single-threaded launcher before executing Go."""
from pathlib import Path
import os
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-002"))
from actor import drop_privileges

if __name__ == "__main__":
    drop_privileges()
    binary = "/usr/local/bin/stacklab"
    os.execve(binary, [binary, *sys.argv[1:]], {"GOMAXPROCS": "1"})
