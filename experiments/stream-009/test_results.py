"""Reproduce the six saved decisions offline with new IXO3 context pairs."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch

import measure


class Decisions(unittest.TestCase):
    def test_exact_results(self):
        output = StringIO()
        with patch("socket.socket", side_effect=AssertionError), redirect_stdout(output):
            measure.main()
        rows = output.getvalue().encode()
        self.assertEqual(len(rows.splitlines()), 6)
        self.assertEqual(rows, Path(__file__).with_name("results.jsonl").read_bytes())
