"""Public BOOTSTRAP-009 evidence supplies both trajectories and all inputs."""
import json
from pathlib import Path
import tempfile
import unittest

from cache10 import recover, seed
from verify_boot import records

PUBLIC = Path(__file__).resolve().parents[1]/"bootstrap-009"/"evidence"


def inputs(source, holder):
    paths = json.loads((PUBLIC/f"paths-{source}.json").read_bytes())["changes"]
    mask = 14 if source == 1 else 7
    local = (PUBLIC/"registry"/f"{source}-{mask}"/"local.bin").read_bytes()
    row = paths[str(holder)]
    return (local, bytes.fromhex(row["initial_update"]), bytes.fromhex(row["update"]),
            bytes.fromhex(paths[str(7-holder)]["update"]))


class PublicCache(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)/"cache"
        self.local, self.first, self.next, self.expected = inputs(1, 3)

    def test_both_directions(self):
        for source, holder in ((1, 3), (2, 4)):
            local, first, update, expected = inputs(source, holder)
            path = self.directory.with_name(str(source))
            seed(path, local, holder, first, update)
            self.assertEqual(list(path.iterdir()), [path/"pair.bin"])
            self.assertEqual((path/"pair.bin").read_bytes(), first+update)
            self.assertEqual(recover(path, local, 7-holder), expected)
            with self.assertRaises(ValueError):
                seed(path, local, holder, first, update)

    def test_missing_and_wrong_bindings(self):
        other = inputs(2, 3)[0]
        with self.assertRaises(ValueError):
            recover(self.directory, self.local, 4)
        for local, holder in ((self.local, 4), (other, 3)):
            with self.assertRaises(ValueError):
                seed(self.directory, local, holder, self.first, self.next)
            self.assertFalse(self.directory.exists())
        seed(self.directory, self.local, 3, self.first, self.next)
        for local, target in ((self.local, 3), (other, 4)):
            with self.assertRaises(ValueError):
                recover(self.directory, local, target)

    def test_restart_revalidates_both_frames(self):
        seed(self.directory, self.local, 3, self.first, self.next)
        pair = self.first+self.next
        # The paired PCAP contains a valid three-vote H1 for slot 3, the size of H2.
        frames, _ = records((PUBLIC/"registry"/"1-14"/"boot.pcap").read_bytes(), 15)
        replay = frames[10]
        self.assertEqual((len(replay), replay[5]), (len(self.next), 3))
        bad = [pair[:-1], pair+b"x", self.first+replay, self.first+self.expected]
        for offset in (200, len(self.first)-1, len(self.first)+200, len(pair)-1):
            bad.append(pair[:offset]+bytes([pair[offset]^1])+pair[offset+1:])
        for index, corrupted in enumerate(bad):
            (self.directory/"pair.bin").write_bytes(corrupted)
            with self.subTest(case=index), self.assertRaises(ValueError):
                recover(self.directory, self.local, 4)


if __name__ == "__main__":
    unittest.main()
