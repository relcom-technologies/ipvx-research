"""Export just the two-port demonstration sources after a specification-only trial."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from device_kit import shared


def examples():
    files = {"START.md": (HERE / "link-examples.md").read_bytes()}
    for group, names in (
        ("route-009", ("link.h", "link.c", "link_answer.c", "link_answer.rs", "test_links.c", "attempt.h",
                       "attempt.c", "link-results.json", "link-observations.md",
                       "link-exercise.md", "link-method.md", "device-exercise.md")),
        ("wire-001", ("ipvx.h", "ipvx.c")),
    ):
        for name in names:
            files[f"experiments/{group}/{name}"] = (HERE.parent / group / name).read_bytes()
    return shared.archive(files)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: link_examples.py NEW_EXAMPLES.zip")
    data = examples()
    with Path(sys.argv[1]).open("xb") as file:
        file.write(data)
