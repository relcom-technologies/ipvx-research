"""Test supervisor preparation without access to an interface."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fabric


class Guard(unittest.TestCase):
    def test_isolation_and_collision(self):
        flags = "NoNewPrivs:1\nSeccomp:2\nCapEff:3000\nCapBnd:3000\n"
        with patch.object(fabric.Path, "cwd", return_value=fabric.Path("/tmp")), \
                patch.object(fabric.Path, "is_file", return_value=True), \
                patch.object(fabric.os, "statvfs", return_value=SimpleNamespace(f_flag=fabric.os.ST_RDONLY)), \
                patch.object(fabric.Path, "read_text", return_value=flags), \
                patch.object(fabric, "interfaces") as ports:
            ports.return_value = {}
            fabric.guard()
            ports.return_value = {"r1p3": dict(flags=[])}
            with self.assertRaisesRegex(ValueError, "existing fixture link"):
                fabric.guard()
            ports.return_value = {"external": dict(flags=["UP"])}
            with self.assertRaisesRegex(ValueError, "external address or active link"):
                fabric.guard()
