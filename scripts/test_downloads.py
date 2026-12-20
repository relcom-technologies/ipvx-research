import unittest

from build_downloads import event_count


class HistoryExport(unittest.TestCase):
    def test_russian_event_count(self):
        for noun, numbers in [
            ("событие", (1, 21, 341)),
            ("события", (2, 3, 4, 22, 342, 344)),
            ("событий", (0, 5, 11, 12, 14, 111, 113, 314, 350)),
        ]:
            for n in numbers:
                with self.subTest(n=n):
                    self.assertEqual(event_count(n), f"{n} {noun}")
