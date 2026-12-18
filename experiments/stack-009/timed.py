"""Measure one STACK-009 assignment. The supervisor never initiates renewal."""
import json
from pathlib import Path
import select
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stack-007"))
from window import Window, A, B, R, S, check, run


class Timed(Window):
    program = HERE / "timed_peer.py"

    def __init__(self, *args):
        super().__init__(*args)
        # Discard the old file-size renewal schedule. Determine the
        # exact count from observed traffic before each transition.
        self.before_retry = 36 + 4*(self.recovery_chunks-8)
        self.base_frames = 307 if self.object_size == 8193 else 31299
        self.frame_limit = self.base_frames+40*8

    def activation(self):
        return dict(super().activation(), timed=True)

    def wait(self, n, stage):
        result = super().wait(n, stage)
        if (n, stage) in ((R, "result"), (S, "held")):
            while ready := select.select(list(self.reverse), [], [], 0)[0]:
                self.drain(ready)
            if n == R:
                self.first_extra = self.kinds[4]-8
                check(24 <= self.first_extra <= 8*40 and not self.first_extra%8, "initial renewals")
                self.before_retry += self.first_extra
            else:
                extra = self.kinds[4]-12-self.first_extra
                check(12 <= extra <= 4*40 and not extra%4, "replacement renewals")
                self.frame_limit = self.base_frames+self.first_extra+extra
        return result


if __name__ == "__main__":
    check(len(sys.argv) == 5 and sys.argv[1] in ("a", "b") and sys.argv[2] in ("r", "s")
          and sys.argv[3] == ("carrier" if sys.argv[2] == "r" else "silent")
          and (sys.argv[4] == "8193" or (sys.argv[4] == "1000000" and
               (sys.argv[1], sys.argv[2]) in (("a", "r"), ("b", "s")))), "assignment")
    result = run(A if sys.argv[1]=="a" else B, R if sys.argv[2]=="r" else S,
                 sys.argv[3], False, int(sys.argv[4]), Timed, "STACK-009")
    print(json.dumps(result, indent=2))
