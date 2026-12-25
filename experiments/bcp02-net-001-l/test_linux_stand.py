"""Check the order and scope of linux_stand.py against a fake kernel. The real one is used by linux_trial.sh."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import linux_stand
from linux_stand import UIDS, LinuxCases
from runners.bcp02.stand import NS


class FakeStand:
    def __init__(self, execute, inode):
        self.created, self.log = {}, []

    def create(self):
        self.created = {name: 1000 + i for i, name in enumerate(NS.values())}
        self.log.append("create")

    def up(self, ready):
        self.log.append(("up", ready))
        return {}

    def cleanup(self, *, archived):
        self.log.append("cleanup")


# Speaks the child protocol on stdout and stops when told.
CHILD = """import json, sys
c = json.load(open(sys.argv[-1]))
print(json.dumps(dict(decision="READY", monotonic=1.0)), flush=True)
sys.exit(0 if sys.stdin.readline().endswith("STOP\\n") else 1)"""


class LinuxStand(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.calls, self.owners, self.audited = [], [], []
        real = linux_stand.popen

        def popen(argv, path, config, *rest):
            self.calls.append((argv, config))
            return real([sys.executable, "-c", CHILD], path, config, *rest)

        for target, value in dict(popen=popen, Stand=FakeStand, reachable=lambda path: None).items():
            self.enterContext(patch.object(linux_stand, target, value))
        self.enterContext(patch.object(linux_stand, "audit_process",
                                       lambda stand, child: self.audited.append((child["key"], len(stand.log))) or {}))
        self.enterContext(patch("os.chown", lambda path, uid, gid: self.owners.append((Path(path).name, uid, gid))))
        self.cases = LinuxCases(self.root, run_id="local-fake-stand", state={}, spools={}, publications={},
                                keys={}, monotonic=lambda: 0.0)
        self.addCleanup(self.cases.selector.close)

    def test_links_go_up_only_after_both_audited_captures(self):
        self.cases.open()
        self.assertEqual(self.cases.stand.log, ["create", ("up", {"L1", "L2"})])
        self.assertEqual(sorted(self.audited), [("L1", 1), ("L2", 1)])  # before "up" was logged
        for (argv, config), (name, node, port) in zip(self.calls, (("L1", "A", "a0"), ("L2", "B", "b0")), strict=True):
            self.assertEqual(argv[:4], ["ip", "netns", "exec", NS[node]])
            self.assertEqual(argv[4:], [sys.executable, "-I", "-B", str(Path(linux_stand.__file__).with_name("stand_node.py"))])
            self.assertEqual((config["uid"], config["namespace_inode"], config["ports"]),
                             (UIDS[name], self.cases.stand.created[NS[node]], [port]))
        self.assertEqual(self.owners, [("L1", 60004, 60004), ("L2", 60004, 60004)])
        self.cases.close()
        self.assertEqual(self.cases.stand.log[-1], "cleanup")
        self.assertEqual(self.cases.children, {})

    def test_a_refused_audit_leaves_the_links_down(self):
        def refuse(stand, child):
            raise ValueError("process-policy audit failed")
        with patch.object(linux_stand, "audit_process", refuse), self.assertRaisesRegex(ValueError, "audit"):
            self.cases.open()
        self.assertEqual(self.cases.stand.log, ["create"])
        self.cases.close()
        self.assertEqual(self.cases.stand.log, ["create", "cleanup"])

    def test_every_role_has_its_own_user(self):
        self.assertEqual(len({UIDS[role] for role in ("A", "R", "B", "L1")}), 4)
        self.assertTrue(set(UIDS.values()) <= set(range(60001, 60005)))


if __name__ == "__main__":
    unittest.main()
