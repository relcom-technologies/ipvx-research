"""Check the publication boundary between two isolated Ethernet cases."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-013"))
from wire_lab import check, run


def validate(case, result):
    path = Path("received.html")
    page = (HERE/"page.html").read_bytes()
    check(result["case"] == case and result["sha256"] == sha256(page).hexdigest(),
          "document or case")
    if case == "cut":
        check(not path.exists() and not path.is_symlink() and result["published"] is False,
              "partial document")
    else:
        check(path.is_file() and not path.is_symlink() and path.read_bytes() == page
              and result["published"] is True, "missing or altered document")


if __name__ == "__main__":
    check(len(sys.argv) == 2, "one port implementation required")
    run(sys.argv[1], order=("cut", "page"), program=HERE/"page_peer.py", validate=validate)
