"""Pack only the optional post-answer example and its build instructions."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from device_kit import shared


def example():
    files = {"START.md": (HERE / "portable-example.md").read_bytes()}
    for group, names in (
        ("route-009", ("portable.c", "portable.zig", "portable_policy.py",
                       "portable-toolchain.lock", "portable_build.sh", "portable_controls.mjs",
                       "portable_run.mjs", "portable_cpu_build.sh", "portable.ld",
                       "portable_cpu.py", "device_cpu.py", "evidence_fixture.py",
                       "evidence.c", "evidence.h", "link.c", "link.h", "attempt.c", "attempt.h")),
        ("wire-001", ("ipvx.c", "ipvx.h")),
    ):
        for name in names:
            files[f"experiments/{group}/{name}"] = (HERE.parent / group / name).read_bytes()
    return shared.archive(files)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: portable_kit.py NEW_EXAMPLE.zip")
    dest = Path(sys.argv[1])
    blob = example()
    with dest.open("xb") as stream:
        stream.write(blob)
    print(sha256(blob).hexdigest(), dest.name)
