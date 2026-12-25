"""Accepted BCP sources still match the hashes recorded for them.

The integration workflow runs the same comparison, but only starts for BCP
paths, and some pinned files live outside them. An edit of browser.yml for the
forum on 2026-11-07 broke it, and nobody saw that until December. This test
runs on every pull request.
"""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AcceptedSources(unittest.TestCase):
    def test_pinned_files_and_history_prefix_are_unchanged(self):
        for script in ('integration/bcp02/preserve.py', 'adapters/bcp02/preserve.py'):
            with self.subTest(script=script):
                done = subprocess.run([sys.executable, '-B', script], cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, 'pinned source changed: ' + done.stderr[-200:])


if __name__ == '__main__':
    unittest.main()
