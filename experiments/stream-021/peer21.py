"""Allow the predeclared wait from opening to local round 3 on node 2."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stream-020"))
from peer20 import Peer, main

if __name__ == "__main__":
    # Match the existing receiver's startup allowance. No grant, reply
    # or transfer deadline is extended, including the first grant round.
    Peer.initial_wait = 12
    main()
