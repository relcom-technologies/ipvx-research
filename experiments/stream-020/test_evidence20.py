"""Offline checks for the exact STREAM-020 capture container."""
import lzma
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence20 as ev

NAMES = ["run.json", "report.json", "control.json", "control.pcap"] + [
    f"node-{n}.json" for n in (1, 2, 3, 4, 7, 13, 19, 22, 23, 24, 27, 33, 39, 42)]


def member(name, data=b"{}", kind=tarfile.REGTYPE, fmt=tarfile.USTAR_FORMAT):
    entry = tarfile.TarInfo(name)
    entry.type, entry.size, entry.mode = kind, len(data), 0o777
    return entry.tobuf(fmt) + data + bytes(-len(data) % 512)


TAR = b"".join(member(n) for n in NAMES) + bytes(1024)
XZ = lzma.compress(TAR, preset=0)


class Archive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.root = home/"out"
        self.root.mkdir()
        self.archive = home/"records.tar.xz"
        self.archive.write_bytes(XZ)

    def rejected(self, raw):
        self.archive.write_bytes(raw)
        with self.assertRaises(ValueError):
            ev.unpack(self.archive, self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_exact_inventory_and_permissions(self):
        with patch.object(lzma, "LZMADecompressor", wraps=lzma.LZMADecompressor) as dec:
            ev.unpack(self.archive, self.root)
            dec.assert_called_once_with(format=lzma.FORMAT_XZ, memlimit=32*1024**2)
        self.assertEqual(set(NAMES), {p.name for p in self.root.iterdir()})
        for path in self.root.iterdir():
            self.assertEqual(path.read_bytes(), b"{}")
            self.assertEqual(path.stat().st_mode & 0o177, 0)
        with self.assertRaisesRegex(ValueError, "empty directory"):
            ev.unpack(self.archive, self.root)
        self.assertEqual((self.root/NAMES[0]).read_bytes(), b"{}")

    def test_gnu_order_and_realistic_sample_sizes(self):
        files = {name: b"{}" for name in NAMES}
        files["node-1.json"] = b"a"*(1024*2000)
        files["node-2.json"] = b"b"*(3053*90)
        files["control.pcap"] = b"c"*(3*1024**2)
        raw = b"".join(member(n, files[n], fmt=tarfile.GNU_FORMAT) for n in reversed(NAMES))
        self.archive.write_bytes(lzma.compress(raw+bytes(1024+(-len(raw)-1024) % 10240), preset=0))
        ev.unpack(self.archive, self.root)
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, files)

    def test_xz_single_stream_and_limits(self):
        for raw in (b"", TAR, XZ[:-1], XZ+b"\0"*4, XZ+XZ,
                    XZ[:-2]+b"xx", lzma.compress(TAR, format=lzma.FORMAT_ALONE, preset=0)):
            with self.subTest(length=len(raw)):
                self.rejected(raw)
        self.assertEqual((ev.INPUT_LIMIT, ev.TAR_LIMIT), (20*1024**2, 32*1024**2))
        with patch.object(ev, "INPUT_LIMIT", len(XZ)-1):
            self.rejected(XZ)
        with patch.object(ev, "TAR_LIMIT", len(TAR)-1):
            self.rejected(XZ)
        with patch.object(ev, "INPUT_LIMIT", len(XZ)), patch.object(ev, "TAR_LIMIT", len(TAR)):
            ev.unpack(self.archive, self.root)

    def test_tar_end_padding_and_headers(self):
        for raw in (TAR[:-1], TAR[:-512], TAR[:-1024], TAR[1024:],
                    TAR+member("extra.json"), TAR+TAR, TAR[:1024]+bytes(1024)+TAR[1024:],
                    TAR[:514]+b"x"+TAR[515:], b"x"+TAR[1:]):
            with self.subTest(length=len(raw)):
                self.rejected(lzma.compress(raw, preset=0))

    def test_disallowed_members_leave_no_partial_output(self):
        for add in (member("run.json"), member("node-5.json"), member("../other"),
                    member("./node-42.json"), member("/node-42.json"),
                    member("node-42.json", b""), member("run.json", b"x"*65537),
                    member("node-42.json", kind=tarfile.SYMTYPE),
                    member("node-42.json", kind=tarfile.LNKTYPE),
                    member("node-42.json", kind=tarfile.DIRTYPE),
                    member("node-42.json", kind=tarfile.FIFOTYPE),
                    member("node-42.json", kind=tarfile.XHDTYPE),
                    member("node-42.json", kind=tarfile.GNUTYPE_LONGNAME)):
            with self.subTest(name=add[:18], kind=add[156:157]):
                self.rejected(lzma.compress(TAR[:-2048]+add+bytes(1024), preset=0))
        self.rejected(lzma.compress(member("run.json", b"x"*65537)+TAR[1024:], preset=0))
        self.assertFalse((self.root.parent/"other").exists())

    def test_symlinks_and_occupied_root(self):
        link = self.root.parent/"link"
        link.symlink_to(self.archive)
        with self.assertRaises(ValueError):
            ev.unpack(link, self.root)
        other = self.root.parent/"other"
        other.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            ev.unpack(self.archive, other)
        (self.root/"run.json").symlink_to(self.archive)
        with self.assertRaises(ValueError):
            ev.unpack(self.archive, self.root)
        self.assertEqual(self.archive.read_bytes(), XZ)


if __name__ == "__main__":
    unittest.main()
