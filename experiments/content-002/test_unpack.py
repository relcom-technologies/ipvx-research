"""Offline checks for the one-request capture envelope."""
from gzip import compress
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from unpack import LIMIT, unpack

CUT = {"report.json": b"{}", "progress.jsonl": b"{}\n", "cut.pcap": b"\x00\x01"}
PAGE = {"report.json": b"{}", "progress.jsonl": b"{}\n", "page.pcap": b"p", "received.html": b"h"}


def entry(name, data, kind=tarfile.REGTYPE, fmt=tarfile.GNU_FORMAT):
    item = tarfile.TarInfo(name)
    item.size, item.type = len(data), kind
    if kind in (tarfile.LNKTYPE, tarfile.SYMTYPE):
        item.linkname = "../outside"
    return item.tobuf(fmt)+data+bytes(-len(data) % 512)


def archive(files, fmt=tarfile.GNU_FORMAT):
    return b"".join(entry(k, v, fmt=fmt) for k, v in files.items())+bytes(1024)


class TestUnpack(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path, self.folder = root/"capture.tar", root/"result"

    def reject(self, data, case="cut"):
        self.path.write_bytes(data)
        with self.assertRaises(ValueError):
            unpack(self.path, self.folder, case)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def accept(self, files, case, data):
        self.path.write_bytes(data)
        self.assertIsNone(unpack(self.path, self.folder, case))
        self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, files)

    def test_cut_busybox_layout(self):
        self.accept(CUT, "cut", archive(CUT))

    def test_page_at_limits(self):
        files = {name: b"x"*size for name, size in zip(PAGE, (65536, 65536, 262144, 8192))}
        self.accept(files, "page", archive(files, tarfile.USTAR_FORMAT).ljust(LIMIT, b"\0"))

    def test_exact_membership(self):
        for case, files in (("page", PAGE), ("cut", CUT)):
            for name in files:
                self.reject(archive({k: v for k, v in files.items() if k != name}), case)
                self.reject(entry(name, b"other")+archive(files), case)
        self.reject(archive(PAGE))
        self.reject(archive(CUT), "page")
        self.reject(archive(CUT), "other")
        self.reject(archive(CUT | {"received.html": b"x"}))
        self.reject(archive(CUT | {"page.pcap": b"x"}))
        self.reject(archive(PAGE | {"extra": b"x"}), "page")

    def test_member_limits(self):
        for name, limit in zip(PAGE, (65536, 65536, 262144, 8192)):
            for size in (0, limit+1):
                self.reject(archive(PAGE | {name: bytes(size)}), "page")
        self.reject(archive(CUT | {"cut.pcap": bytes(262145)}))

    def test_unusual_names_links_and_extension_headers(self):
        tail = archive({k: v for k, v in CUT.items() if k != "report.json"})
        for name in ("./report.json", "/report.json", "../outside", "dir/report.json",
                     "report.json\0hidden", "report.json ", "report.json/", "REPORT.JSON"):
            self.reject(entry(name, b"x")+tail)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE,
                     tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_SPARSE):
            self.reject(entry("report.json", b"x", kind)+tail)

    def test_framing(self):
        good = archive(CUT)
        for bad in (b"", good[:-1], good[:-512], good[:1024], good+good, good+b"\x01",
                    good.ljust(LIMIT+512, b"\0"), compress(good).ljust(10240, b"\0")):
            self.reject(bad)
        for index in (148, 514, -1):
            bad = bytearray(good)
            bad[index] ^= 1
            self.reject(bad)

    def test_no_replacement_or_partial_directory(self):
        self.path.write_bytes(archive(CUT))
        with patch.object(Path, "write_bytes", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                unpack(self.path, self.folder, "cut")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.folder.mkdir()
        with self.assertRaises(FileExistsError):
            unpack(self.path, self.folder, "cut")
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_reject_input_links(self):
        self.path.write_bytes(archive(CUT))
        link = self.path.with_name("link.tar")
        try:
            link.symlink_to(self.path)
        except (NotImplementedError, OSError):
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            unpack(link, self.folder, "cut")
        self.assertFalse(self.folder.exists())


if __name__ == "__main__":
    unittest.main()
