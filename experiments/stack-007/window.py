"""STACK-007. The fixture never instructs an actor to fail over."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-006"))
from duplex import A, B, R, S, Duplex, check, run


class Window(Duplex):
    program = HERE/"window_peer.py"
    retries, duplicates = 8, 4

    def __init__(self, *args):
        super().__init__(*args)
        # 16 initial frames at the fault instead of 3, with seven more
        # chunks retried before the state update instead of sent after it.
        self.recovery_chunks += 7
        self.before_retry += 13
        self.frame_limit += 13

    def activation(self):
        return dict(super().activation(), windowloss=True)


if __name__ == "__main__":
    check(len(sys.argv) == 6 and sys.argv[1] in ("A","B") and sys.argv[2] in ("R","S")
          and sys.argv[4] in ("refresh","withdraw") and sys.argv[5] in ("8193","1000000"), "parameters")
    result = run(A if sys.argv[1]=="A" else B, R if sys.argv[2]=="R" else S,
                 sys.argv[3], sys.argv[4]=="withdraw", int(sys.argv[5]), Window, "STACK-007")
    print(json.dumps(result, indent=2))
