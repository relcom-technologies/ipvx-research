from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import socket
from struct import unpack_from
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from verify_live import A, S, EPOCH, PROFILE, check, mac, verify
from live import promote
from network import view
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Checkpoint, Reject
from bcp.state import Node, Snapshot

EVIDENCE = Path(__file__).resolve().parent/"evidence"


def raw(label):
    path = EVIDENCE/label
    return (json.loads((path/"report.json").read_bytes()),
            (path/"boot.pcap").read_bytes(), (path/"transfer.pcap").read_bytes())


def spans(data):
    pos = 24
    while pos < len(data):
        size = unpack_from("<I", data, pos+8)[0]
        yield pos, pos+16+size
        pos += 16+size


class Captures(unittest.TestCase):
    def test_matrix_no_network(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            for n, mode, action in product("ab", ("carrier","silent"), ("refresh","withdraw")):
                label = f"{n}-{mode}-{action}"
                with self.subTest(label=label):
                    result = verify(EVIDENCE/label)
                    self.assertEqual((result["source"], result["fault"]), ("ab".index(n)+1, mode))
                    self.assertEqual(result["signed_completion"], action == "refresh")
                    self.assertEqual((result["data_frames"], result["issuer_frames"], result["confirmed_bytes"]),
                                     (294,18,8193) if action == "refresh" else (27,15,128))
                    self.assertFalse(result["live_finality"])
                    self.assertFalse(result["independent_operators"])
                    self.assertLessEqual(result["reported_recovery_us"], 2000000)

    def test_modified_signatures_proofs_and_frames_after_rehash(self):
        report, boot, data = raw("a-carrier-refresh")
        for original, indices in [(boot,(1,8,12,15,17)), (data,(2,17,21,24,30,39,212,293))]:
            for i in indices:
                with self.subTest(frame=i):
                    value = bytearray(original)
                    value[list(spans(original))[i][1]-1] ^= 1
                    edited = deepcopy(report)
                    if original is boot:
                        edited["bootstrap"]["sha256"] = sha256(value).hexdigest()
                        inputs = (bytes(value), data)
                    else:
                        edited["pcap_sha256"] = sha256(value).hexdigest()
                        inputs = (boot, bytes(value))
                    with self.assertRaises((InvalidSignature, ValueError)):
                        check(edited, *inputs)

    def test_reordered_sequence_and_cross_phase(self):
        report, boot, data = raw("a-silent-refresh")
        rows = list(spans(data))
        # Two DATA on the same directed link after renewal, then a pair
        # straddling the cutover. Preserve capture times and rehash.
        offsets = [i for i,(p,end) in enumerate(rows)
                   if i >= 27 and data[p+16+20] == 5 and data[p+16+11] == A]
        for i,j in [(offsets[0],offsets[1]), (23,offsets[0])]:
            first, last = rows[i], rows[j]
            altered = bytearray(data)
            a,b = first[0]+16, first[1]
            c,d = last[0]+16, last[1]
            self.assertEqual(b-a,d-c)
            altered[a:b], altered[c:d] = data[c:d], data[a:b]
            report["pcap_sha256"] = sha256(altered).hexdigest()
            with self.assertRaises((InvalidSignature, ValueError)):
                check(report, boot, bytes(altered))

    def test_clock_completion_and_counters(self):
        report, boot, data = raw("b-silent-withdraw")
        for alter in (lambda r: r["actors"]["2"].update(retry_us=42),
                      lambda r: r["actors"]["1"].update(prefix=8193),
                      lambda r: r["actors"]["3"].update(stopped_us=0),
                      lambda r: r["times"].update(withdraw_us=0),
                      lambda r: r["link_deltas"]["ix13"].__setitem__(4,1),
                      lambda r: r["bootstrap"]["counters"]["iba2"].__setitem__(1,0),
                      lambda r: r["endpoint_statements"].update(result={}),
                      lambda r: r["actors"]["4"].update(refusal="EXPIRED"),
                      lambda r: r.update(live_finality=True)):
            edited = deepcopy(report)
            alter(edited)
            with self.assertRaises(ValueError):
                check(edited, boot, data)

    def test_wrong_signer_and_mismatched_captures(self):
        report, boot, data = raw("a-carrier-refresh")
        other, other_boot, other_data = raw("b-carrier-refresh")
        report["pcap_sha256"] = other["pcap_sha256"]
        with self.assertRaises((InvalidSignature, ValueError)):
            check(report, boot, other_data)
        other["test_trust"]["witnesses"] = report["test_trust"]["witnesses"]
        with self.assertRaises((InvalidSignature, ValueError)):
            check(other, other_boot, other_data)


class Handover(unittest.TestCase):
    def setUp(self):
        self.journal = Journal()
        self.addCleanup(self.journal.close)
        self.node = Node(S,b"o"*20,1,b"k"*32,b"x"*32,1,2)
        self.old = Snapshot(PROFILE, Checkpoint(1,b"a"*32,b"s"*32,EPOCH), {S:self.node}, {}, {})
        self.new = replace(self.old, checkpoint=Checkpoint(2,b"b"*32,b"s"*32,EPOCH+1))
        self.core = Core(PROFILE, S, mac(S), view(self.old,self.new), self.journal)
        self.core._last_monotonic = 3.25
        self.core._hello_at = 2.75
        self.core._control_tokens = 13
        self.core._control_at = 3.2
        for pool in ("_sessions","_routes","_floors","_hellos","_confirms","_challenges"):
            getattr(self.core,pool)[1] = object()

    def test_replay_history_survives_cutover_but_sessions_do_not(self):
        msg = (A,b"m"*32,b"r"*32)
        self.assertEqual(self.journal.deliver(*msg), "NEW")
        promote(self.core,EPOCH+1)
        self.assertEqual(self.core.state.packet,self.new)
        self.assertEqual(self.journal.deliver(*msg), "DUPLICATE")
        self.assertEqual((self.core._last_monotonic,self.core._hello_at,
                          self.core._control_tokens,self.core._control_at),(3.25,2.75,13,3.2))
        for pool in ("_sessions","_routes","_floors","_hellos","_confirms","_challenges"):
            self.assertEqual(getattr(self.core,pool),{})

    def test_changed_key_epoch_owner_missing_node_gap_and_staleness(self):
        for changed in (replace(self.new,nodes={S:replace(self.node,signing_key=b"d"*32)}),
                        replace(self.new,nodes={S:replace(self.node,epoch=2)}),
                        replace(self.new,nodes={S:replace(self.node,owner=b"x"*20)}),
                        replace(self.new,nodes={}),
                        replace(self.new,checkpoint=replace(self.new.checkpoint,number=3))):
            self.core.state = view(self.old,changed)
            with self.assertRaises(Reject):
                promote(self.core,EPOCH+1)
            self.assertEqual(self.core.state.packet,self.old)
        self.core.state = view(self.old,self.new)
        with self.assertRaisesRegex(Reject,"STATE_STALE"):
            promote(self.core,EPOCH+1801)
        self.assertEqual(self.core.state.packet,self.old)
