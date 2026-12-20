"""Check both STREAM-019 handouts without building or running a transfer."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile, ZIP_STORED

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import export19


def digest_line(name, raw):
    return f"{sha256(raw).hexdigest()}  {name}\n".encode()


class Export(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()

    def unpack(self, blob, names):
        with ZipFile(BytesIO(blob)) as archive:
            self.assertEqual(archive.namelist(), sorted(names | {"SHA256SUMS.txt"}))
            for info in archive.infolist():
                self.assertEqual(info.compress_type, ZIP_STORED)
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(info.external_attr >> 16, 0o100644)
            files = {name: archive.read(name) for name in names}
            sums = b"".join(digest_line(k, files[k]) for k in sorted(files))
            self.assertEqual(archive.read("SHA256SUMS.txt"), sums)
            return files

    def sources(self, blob):
        names = {"experiments/stream-019/"+name for name in (
            "plan.md", "build19.py", "path19.go", "group19.go", "permit19.go", "main19.go",
            "path19_test.go", "group19_test.go", "permit19_test.go")}
        names.update({"experiments/stream-002/wire.go", "experiments/stream-002/object.go",
                      "experiments/stream-002/file_source.go", "experiments/stream-018/gate18.go"})
        for name, data in self.unpack(blob, names).items():
            self.assertEqual(data, (HERE.parents[1]/name).read_bytes())
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return self.root/"experiments"

    def test_inventory_and_offline_staging(self):
        source, review = export19.package(HERE.parent)
        inputs = self.sources(source)
        checks = self.unpack(review, {"check19.py", "test_check19.py", "source.sha256"})
        self.assertEqual(checks["source.sha256"], digest_line("stream-019-source.zip", source))
        for name in ("check19.py", "test_check19.py"):
            self.assertEqual(checks[name], (HERE/name).read_bytes())
        # Exercise only the local copy of the source preparation step.
        script = ("import sys,pathlib; sys.path.insert(0, str(pathlib.Path.cwd())); "
                  "import build19; build19.stage(pathlib.Path(sys.argv[1]))")
        stage = self.root/"staging"
        stage.mkdir()
        subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script, str(stage)],
                       cwd=inputs/"stream-019", check=True)
        self.assertEqual(len(list(stage.glob("*.go"))), 11)
        self.assertIn(b"func gate18Main()", (stage/"gate18.go").read_bytes())

    def test_ignore_unlisted_files_and_refuse_changed_sources(self):
        source, review = export19.package(HERE.parent)
        inputs = self.sources(source)
        local = inputs/"stream-019"
        for name in ("check19.py", "test_check19.py"):
            (local/name).write_bytes((HERE/name).read_bytes())
        for name in ("short.jsonl", "build.json", "other.go", "results.zip"):
            (local/name).write_bytes(b"exclude")
        self.assertEqual(export19.package(inputs), (source, review))
        (local/"group19.go").write_bytes(b"changed")
        revised, rebound = export19.package(inputs)
        self.assertNotEqual(revised, source)
        self.assertNotEqual(rebound, review)
        shared = inputs/"stream-018/gate18.go"
        shared.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "source digest"):
            export19.package(inputs)
        shared.rename(shared.with_suffix(".saved"))
        shared.symlink_to(HERE.parent/"stream-018/gate18.go")
        with self.assertRaisesRegex(ValueError, "regular source"):
            export19.package(inputs)

    def test_cli_reproducibility_and_existing_destination(self):
        def run(*args):
            return subprocess.run([sys.executable, "-I", "-S", "-B", str(HERE/"export19.py"), *args],
                                  cwd=self.root, capture_output=True, timeout=10)
        names = ("stream-019-source.zip", "stream-019-review.zip")
        self.assertNotEqual(run().returncode, 0)
        first = self.root/"first"
        second = self.root/"second"
        for folder in (first, second):
            result = run(folder)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(p.name for p in folder.iterdir()), sorted(names))
            self.assertEqual(result.stdout, b"".join(
                digest_line(name, (folder/name).read_bytes()) for name in names))
        for name in names:
            self.assertEqual((first/name).read_bytes(), (second/name).read_bytes())
        (first/names[0]).write_bytes(b"keep")
        self.assertNotEqual(run(first).returncode, 0)
        self.assertEqual((first/names[0]).read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
