"""Functional checks for the offline ROUTE-003 bounds probes."""
import unittest

from bounds import announce, cache_case, chain, clock, path_case, pick
from bcp.wire import Reject, domain, ethernet
from topology import mac, sign


class Bounds(unittest.TestCase):
    def test_exact_mtu_and_one_extra_byte(self):
        for count, limit in enumerate((640, 568, 496, 424, 352, 280, 208), start=2):
            with self.subTest(nodes=count):
                row = path_case(count)
                self.assertEqual(row["suffix_nodes"], count - 1)
                self.assertEqual(row["route_bytes"], 240 + 144 * (count - 1))
                self.assertEqual(row["plaintext_bytes"], limit)
                self.assertEqual(row["data_bytes"], 1500)
                self.assertEqual(row["delivery"], "NEW")
                self.assertEqual(row["oversize_choice"], "NO_AUTHORIZED_ROUTE")
                self.assertEqual(row["oversize_packet"], "PACKET_TOO_LARGE")

    def test_eight_node_suffix_cannot_make_a_nine_node_path(self):
        row = path_case(9)
        self.assertEqual((row["suffix_nodes"], row["route_bytes"]), (8, 1392))
        self.assertEqual(row["choice"], "NO_AUTHORIZED_ROUTE")
        self.assertEqual(row["authorization"], "ROUTE_INVALID")

    def test_corrupt_last_suffix_signature_with_valid_link_signature(self):
        with chain(8) as sender, chain(8) as receiver:
            route = announce(sender)
            body = bytearray(route.body[:-64])
            body[-1] ^= 1
            signed = route.header + bytes(body)
            raw = signed + sign(2).sign(domain("route-link") + signed)
            with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
                receiver[1].receive(ethernet(mac(1), mac(2), raw), **clock())
            self.assertEqual(receiver[1].routes(**clock()), [])
            with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
                pick(receiver, 1)

    def test_cache_capacity_expiry_and_recovery(self):
        row = cache_case()
        self.assertEqual(row["entries"], 64)
        self.assertEqual(row["advertisement_65"], "POLICY_DENIED")
        self.assertEqual(row["retry_65"], "SESSION_REPLAY")
        self.assertEqual(row["at_five_seconds"], 64)
        self.assertEqual(row["after_first_expiry"], 63)
        self.assertEqual(row["after_refill"], 64)
        self.assertEqual(row["all_expired"], "NO_AUTHORIZED_ROUTE")
        self.assertEqual(row["refreshed_path"], (1, 2))
