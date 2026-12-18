"""One isolated delayed receipt trial with autonomous actors."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stack-007"))
from window import Window, A, R, S, check, run


class Delayed(Window):
    delayed_receipts = 1

    def __init__(self, *args):
        super().__init__(*args)
        self.before_retry += 4
        self.frame_limit += 4

    def command(self, n):
        if n == R:
            return [sys.executable, "-I", "-B", str(HERE / "delay.py"), str(n)]
        return super().command(n)


if __name__ == "__main__":
    check(tuple(sys.argv[1:]) in (("carrier", "8193"), ("silent", "8193"),
                                 ("silent", "1000000")), "assignment")
    result = run(A, S, sys.argv[1], False, int(sys.argv[2]), Delayed, "STACK-008")
    print(json.dumps(result, indent=2))
