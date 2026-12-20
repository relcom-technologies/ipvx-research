"""Independent, signed wave examples over an in-memory STREAM-014 opening."""
from contextlib import ExitStack
from copy import copy
from dataclasses import replace
from hashlib import sha256
from struct import pack
import unittest

import audit_waves
from audit_bulk import PACKET, PCAP, TOTAL
from bcp.wire import ethernet
from runners.bcp02.routes import advertise
from sites import Sites
from topology import NOW, PROFILE, connection, edge, mac, sign
from verify14 import packets


def binding(lab):
    nodes = lab.paths[1]
    chunks = [PROFILE, lab.snap.checkpoint.encode(), lab.snap.checkpoint.encode()]
    chunks.extend(bytes.fromhex(r["context"]) for r in lab.report["opens"])
    chunks.extend((lab.source.to_bytes(32), pack(">QQQ", TOTAL, 4_000_000, 6_700_000), b"\1\1\10"))
    for n in nodes:
        chunks.append(n.to_bytes(32)+bytes(7)+b"\1")
    for chain in (nodes, nodes[::-1]):
        identifiers = [connection(chain[0], chain[-1])]
        identifiers.extend(edge(a, b) for a, b in zip(chain, chain[1:]))
        chunks.extend(x+bytes(7)+b"\1" for x in identifiers)
    chunks.extend(lab.session[p] for p in zip(nodes, nodes[1:]))
    return sha256(b"".join(chunks)).digest()


def signed(lab, variant, *, flaw=None):
    nodes = lab.paths[1]
    origins = [1000+100*i for i in range(8)]
    actions = []
    events = [dict(op="renew", at=2_500_000, seen=2_500_005, lane=1, until=6_700_000)]
    row = dict(source=lab.source, variant=variant, fault="final", receiver=[],
               timing=dict(events=events, renewed=None), waves=dict(origins=origins, actions=actions))
    chain = nodes + nodes[-2::-1]
    count = {"pass": 14, "outbound": 4, "inbound": 11}[variant]
    raw = bytearray(PCAP)
    request = bytes(32)
    for i, node in enumerate(chain[:count+int(variant == "pass")]):
        sent = 2_500_100+3000*i
        seen = sent+1500
        origin = origins[nodes.index(node)]
        grant = sent-origin+500 if i >= 7 else None
        actions.append([node, sent, sent-origin+1400, grant, seen])
        if i == 7:
            row["timing"]["renewed"] = sent+500
            row["receiver"].append([sent+500, seen, dict(op="granted", at=sent+510,
                                                        lane=1, until=6_700_000)])
        if i == 14:
            events.append(dict(op="granted", lane=1, until=6_700_000, at=sent+510, seen=seen))
            break
        if i in (0, 7):
            phase = i//7
            random = bytes([phase+1])*16
            if flaw == "repeat":
                random = bytes([1])*16
            if flaw == "different":
                random = bytes([phase+3])*16
            scope = bytes(32) if flaw == "scope" else binding(lab)
            prior = bytes(32) if flaw == "answer" else request
            digest = sha256(b"IPvX/STREAM-015/route\0"+scope+bytes([phase])+prior+random).digest()
            nonce = random+digest[:16]
            if i == 0:
                request = nonce
            suffix = None
        peer = chain[i+1]
        number = lab.sequence[node, peer]+1+int(flaw == "gap" and i == count-1)
        session = lab.session[node, peer]
        if flaw == "session" and i == count-1:
            session = bytes(32)
        issued = NOW+4+int(flaw == "future")
        expires = issued+(3 if flaw == "duration" else 2)
        suffix = advertise(PROFILE, lab.snap.checkpoint, lab.snap.nodes[node], sign(node),
                           session, number, nonce, issued, expires, suffix=suffix,
                           edge=(edge(node, chain[i-1]), 1) if suffix else None, view=lab.view)
        packet = ethernet(mac(peer), mac(node), suffix.encode())
        raw.extend(PACKET.pack(*divmod(seen, 1_000_000), len(packet), len(packet)))
        raw.extend(packet)
    return row, bytes(raw)


class Waves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        cls.labs = {}
        for source in (1, 2):
            lab = Sites(source, "final", stack)
            lab.admit(bytes(TOTAL))
            lab.start_clock(lambda: 0)
            lab.cut()
            cls.labs[source] = lab

    def inputs(self, variant="pass", *, source=1, flaw=None):
        lab = self.labs[source]
        row, raw = signed(lab, variant, flaw=flaw)
        lanes = [dict(nodes=p, context=bytes.fromhex(op["context"]),
                      sessions=[lab.session[pair] for pair in zip(p, p[1:])])
                 for p, op in zip(lab.paths, lab.report["opens"], strict=True)]
        cores = {}
        for node in lab.paths[1]:
            core = copy(lab.cores[node])
            core._floors = core._floors.copy()
            core._routes = core._routes.copy()
            core._sessions = core._sessions.copy()
            cores[node] = core
        return row, raw, lanes, cores, list(packets(bytes(lab.capture)))

    def test_complete_and_dropped(self):
        for source in (1, 2):
            for variant, frames, grants in (("pass", 14, 8), ("outbound", 4, 0), ("inbound", 11, 4)):
                with self.subTest(source=source, variant=variant):
                    args = self.inputs(variant, source=source)
                    summary = audit_waves.verify(*args)
                    self.assertEqual(summary, dict(renewal_frames=frames, local_grants=grants,
                                     refresh_us=args[0]["waves"]["actions"][-1][4]-2_500_005))
                    # An omitted ingress must not leave the dropped route in a cache.
                    if variant != "pass":
                        raw = list(packets(args[1]))[-1]
                        receiver = args[3][raw[5]]
                        self.assertNotIn(raw[14:], receiver._routes)

    def test_authenticate_even_the_last_drop(self):
        for variant in ("outbound", "inbound"):
            for flaw in ("gap", "session"):
                with self.subTest(variant=variant, flaw=flaw), self.assertRaises(ValueError):
                    audit_waves.verify(*self.inputs(variant, flaw=flaw))
            row, raw, *inputs = self.inputs(variant)
            for changed in (raw[:-1], raw+b"x", raw[:-1]+bytes([raw[-1] ^ 1])):
                # Replay starts from fresh opening state for each independent rejection.
                with self.assertRaises(ValueError):
                    audit_waves.verify(row, changed, *self.inputs(variant)[2:])

    def test_valid_signatures_wrong_scope_time_and_suffix(self):
        for flaw in ("scope", "answer", "future", "duration", "repeat"):
            with self.subTest(flaw=flaw), self.assertRaises(ValueError):
                audit_waves.verify(*self.inputs(flaw=flaw))
        row, original, *inputs = self.inputs()
        _, other = signed(self.labs[1], "pass", flaw="different")
        boundary = len(PCAP)+PACKET.size+len(next(packets(original)))
        with self.assertRaisesRegex(ValueError, "signed suffix"):
            audit_waves.verify(row, other[:boundary]+original[boundary:], *inputs)

    def test_actor_order_grants_and_projection(self):
        for i, field, delta in ((3, 0, 1), (2, 1, -3000), (1, 2, -1402), (1, 2, 102),
                                (8, 3, 901), (8, 3, -502), (12, 4, 1)):
            row, *rest = self.inputs()
            row["waves"]["actions"][i][field] += delta
            with self.subTest(i=i, field=field), self.assertRaises(ValueError):
                audit_waves.verify(row, *rest)
        for i, grant in ((5, 0), (7, None), (14, True)):
            row, *rest = self.inputs()
            row["waves"]["actions"][i][3] = grant
            with self.assertRaises(ValueError):
                audit_waves.verify(row, *rest)
        row, *rest = self.inputs()
        row["waves"]["actions"][1][2] += 101
        audit_waves.verify(row, *rest)  # One microsecond of rounding is legal.

    def test_endpoint_observations(self):
        for issue in ("rx", "tx", "late", "grant", "origin"):
            row, *rest = self.inputs()
            if issue == "rx":
                row["receiver"][0][1] -= 1
            elif issue == "tx":
                row["timing"]["events"][-1]["seen"] -= 1
            elif issue == "late":
                row["waves"]["actions"][-1][4] = 3_000_005
            elif issue == "grant":
                row["timing"]["renewed"] += 1
            else:
                row["waves"]["origins"][0] = False
            with self.subTest(issue=issue), self.assertRaises(ValueError):
                audit_waves.verify(row, *rest)

    def test_setup_material_and_local_policy(self):
        for issue in ("path", "session", "context", "history", "view", "missing"):
            row, raw, lanes, cores, setup = self.inputs()
            local = cores[lanes[1]["nodes"][3]]
            if issue == "path":
                lanes.reverse()
            elif issue == "session":
                lanes[1]["sessions"][4] = bytes(32)
            elif issue == "context":
                lanes[0]["context"] = bytes(32)
            elif issue == "history":
                setup.pop()
            elif issue == "view":
                snap = local.state.latest
                checkpoint = replace(snap.checkpoint, number=2)
                local.state = replace(local.state, latest=replace(snap, checkpoint=checkpoint))
            else:
                local._sessions.clear()
            with self.subTest(issue=issue), self.assertRaises(ValueError):
                audit_waves.verify(row, raw, lanes, cores, setup)


if __name__ == "__main__":
    unittest.main()
