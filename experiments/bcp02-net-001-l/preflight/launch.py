"""Local executable check in the restricted service, before checkpoint lookup."""
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


REG = Path(__file__).resolve().parents[2] / "bcp02-reg-001-lc"
REG_DIGEST = "25e2a2a7a6af4d9111aa37fd111433ab32c5b23bdc7cd11008dc02b3f1f2a5b1"
VERSION = "0.12.0"


class Refused(Exception):
    """Only fixed reason codes are safe for the public diagnostic log."""


def references():
    """Return the checked protocol and result from the same immutable bytes."""
    plan = (REG / "protocol.json").read_bytes()
    if sha256(plan).hexdigest() != REG_DIGEST:
        raise Refused("protocol_changed")
    protocol = json.loads(plan)
    result = (REG / "result.json").read_bytes()
    if sha256(result).hexdigest() != protocol["results"]["sha256"]:
        raise Refused("result_changed")
    record = json.loads(result)
    if protocol["helios"]["version"] != VERSION or record["client_version"] != "helios-" + VERSION:
        raise Refused("release_changed")
    return protocol, record


def binary_pin():
    return references()[1]["helios_binary_sha256"]


def check(path):
    """Require a private, fixed installation for the duration of this series."""
    expected = binary_pin()
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise Refused("service_identity")
    if not path.is_absolute() or not stat.S_ISREG(path.lstat().st_mode):
        raise Refused("invalid_path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as binary:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022):
            raise Refused("unsafe_mode")
        noexec = getattr(os, "ST_NOEXEC", 0)
        if not noexec:
            raise Refused("mount_unknown")
        if os.fstatvfs(fd).f_flag & noexec:
            raise Refused("mount_noexec")
        if not os.access(path, os.X_OK):
            raise Refused("not_executable")
        if file_digest(binary, "sha256").hexdigest() != expected:
            raise Refused("binary_changed")
        if not os.path.samestat(info, path.lstat()):
            raise Refused("file_replaced")
        try:
            run = subprocess.run([str(path), "--version"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
        except subprocess.TimeoutExpired as err:
            raise Refused("version_timeout") from err
        except OSError as err:
            raise Refused("exec_failed") from err
        if run.returncode:
            raise Refused("version_failed")
        line = run.stdout.removesuffix(b"\n")
        if line not in (f"helios {VERSION}".encode(), f"helios-cli {VERSION}".encode()):
            raise Refused("unexpected_version")
        if not os.path.samestat(info, path.lstat()):
            raise Refused("file_replaced")
    return dict(stage="executable_checked", version=line.decode("ascii"), binary_sha256=expected)


def main(argv):
    if len(argv) != 2:
        print("usage: launch.py /absolute/path/to/helios", file=sys.stderr)
        return 2
    try:
        report = check(Path(argv[1]))
    except (Refused, OSError, ValueError) as err:
        reason = str(err) if isinstance(err, Refused) else "file_error"
        print(json.dumps(dict(stage="executable_check_failed", reason=reason)))
        return 2
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
