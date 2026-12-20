"""Local choice thresholds. Integration tests supply real signed routes."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fresh_return import Flow, FreshReturn


class FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.route = SimpleNamespace(nodes=(1, 3, 5, 2), edges=("a", "b", "c"), session="up")
        self.allowed = SimpleNamespace(nodes=(1, 6, 8, 2))
        self.stamp = dict(path=(3, 5, 2), edges=("b", "c"), session="up", issued=12)
        self.core = SimpleNamespace(routes=lambda **kw: [SimpleNamespace(fields=self.stamp)])
        self.flow = FreshReturn(self.core, 2, ("test", 1))
        self.flow.avoid = self.route.nodes
        self.flow.confirmed_issue = 11

    def choose(self):
        with patch.object(Flow, "initial", return_value=self.route), \
                patch.object(self.flow, "_pick", return_value=self.allowed) as disjoint:
            selected = self.flow.initial(6_000_000, 224, now=12, clock_trusted=True, up={})
            if selected is self.allowed:
                disjoint.assert_called_once_with(6000000, 224, self.route.nodes, {}, 12, True)
            else:
                disjoint.assert_not_called()
            return selected

    def test_strictly_newer(self):
        self.assertIs(self.choose(), self.route)
        for issued in (10, 11):
            self.stamp["issued"] = issued
            self.assertIs(self.choose(), self.allowed)

    def test_same_route(self):
        for key, value in (("path", (3, 4, 2)), ("edges", ("d", "c")), ("session", "other")):
            with self.subTest(key=key), patch.dict(self.stamp, {key: value}):
                self.assertIs(self.choose(), self.allowed)

    def test_without_previous_receipt(self):
        self.flow.confirmed_issue = None
        self.assertIs(self.choose(), self.route)
