"""Only admit complete, flat evidence from the container."""
from io import BytesIO
from pathlib import Path
import tarfile
import tempfile
import unittest

from fixture import CASES
from unpack_linux import unpack


NAMES = ["links.json", "results.json", "attempts.jsonl"] + [f"{s}-{f}.pcap" for s, f in CASES]


class Archive(unittest.TestCase):
    def write(self, name, entries):
        with tarfile.open(name, "w") as archive:
            for path, data, kind in entries:
                member = tarfile.TarInfo(path)
                member.type = kind
                member.size = len(data)
                archive.addfile(member, BytesIO(data))

    def test_complete_once(self):
        with tempfile.TemporaryDirectory() as work:
            source, out = Path(work)/"input.tar", Path(work)/"out"
            self.write(source, [(name, name.encode(), tarfile.REGTYPE) for name in NAMES])
            unpack(source, out)
            self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()},
                             {name: name.encode() for name in NAMES})
            with self.assertRaises(FileExistsError):
                unpack(source, out)

    def test_reject_incomplete_or_unexpected_output(self):
        with tempfile.TemporaryDirectory() as work:
            source, out = Path(work)/"input.tar", Path(work)/"out"
            entries = [(name, b"1", tarfile.REGTYPE) for name in NAMES[1:]]
            for subset in [
                [], [("results.json", b"x", tarfile.REGTYPE)],
                [("links.json", b"", tarfile.SYMTYPE)],
                [("links.json", b"0"*65537, tarfile.REGTYPE)],
                [("../links.json", b"0", tarfile.REGTYPE)],
                [("a.partial", b"0", tarfile.REGTYPE)],
                [("links.json", b"0", tarfile.REGTYPE)]*2,
            ]:
                self.write(source, entries+subset)
                with self.assertRaises(ValueError):
                    unpack(source, out)
                self.assertFalse(out.exists())
