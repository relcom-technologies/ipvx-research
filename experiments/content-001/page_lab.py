"""Check publication for the CONTENT-001 pair or one CONTENT-002 request."""
from hashlib import sha256
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-013"))
from wire_lab import check, run


def validate(case, result, request=None):
    path = Path("received.html")
    page = (HERE/"page.html").read_bytes()
    check(result["case"] == case and result["sha256"] == sha256(page).hexdigest(),
          "document or case")
    if request is not None:
        check(result["request"] == request, "request mismatch")
    if case == "cut":
        check(not path.exists() and not path.is_symlink() and result["published"] is False,
              "partial document")
    else:
        check(path.is_file() and not path.is_symlink() and path.read_bytes() == page
              and result["published"] is True, "missing or altered document")


def main(worker, *navigation):
    check(Path.cwd() == Path("/tmp") and worker in ("python", "go"), "test context")
    order, request = ("cut", "page"), None
    if navigation:
        case, request, resource = navigation
        check(case in order and re.fullmatch("[0-9a-f]{32}", request)
              and request != "0"*32 and resource == "one.lab/", "invalid navigation")
        with Path("navigation.txt").open("xb") as record:
            record.write(("\n".join(navigation)+"\n").encode("ascii"))
        order = (case,)
    run(worker, order=order, program=HERE/"page_peer.py",
        validate=lambda case, result: validate(case, result, request))


if __name__ == "__main__":
    main(*sys.argv[1:])
