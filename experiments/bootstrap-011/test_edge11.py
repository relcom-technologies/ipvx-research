"""Exercise renewal at the previously inconsistent timestamp with real DATA."""
from pathlib import Path
import tempfile
import unittest

from issuer11 import Issuer
from path11 import PathLab
from relay9 import devices
from bcp.wire import Reject


class RouteBoundary(unittest.TestCase):
    def test_delivery_on_grid(self):
        actors, _ = devices()
        with tempfile.TemporaryDirectory() as work:
            issuer = Issuer(Path(work), actors, 1)
            issuer.issue(1)
            with PathLab(1, 3, issuer.local, actors, issuer.enrollment, issuer.first_votes) as trial:
                for h in (2, 3, 4):
                    trial.tick(3000*(h-1))
                    trial.reader.update(issuer.issue(h)[3])
                    if h == 2:
                        trial.release()
                        trial.tick(4310)
                        trial.renew()
                for ms in (9309, 9310):
                    trial.tick(ms)
                    for n in (1, 2):
                        self.assertEqual(trial.probe(n), "SENT")
                count = len(trial.sent)
                trial.tick(9311)
                for n in (1, 2):
                    with self.assertRaises(Reject) as caught:
                        trial.probe(n)
                    self.assertEqual(caught.exception.code, "NO_AUTHORIZED_ROUTE")
                self.assertEqual(len(trial.sent), count)
                trial.tick(9312)
                trial.renew()
                for n in (1, 2):
                    self.assertEqual(trial.probe(n), "SENT")
