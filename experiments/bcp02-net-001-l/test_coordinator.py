"""Run the whole NET-001-L order against one local EVM, synthetic blocks and a simulated clock.

The ten base cases use the pinned F node on the live state ports, see base_fixture.py.

The chain has a block every 12 s and opens a 30 s light-client window per epoch,
so the finalized point moves two or three times inside every wait. Times are
chosen by the test and say nothing about Sepolia, Helios or the stand.
"""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from adapters.bcp02.codec import hexdata, hx
from adapters.bcp02.store import Store
from audit import ROOT, audit
from base_cases import BASE, review_case
from base_fixture import TICK, CaseLab
from bcp import build
from bcp.wire import Checkpoint, Reject, ethernet, uint
from coordinator import Coordinator, Stand
from decision import _create, check_copy
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import encryption, h, mac, signing
from lightclient.bcp02.light import LightAdapter
from outage_evidence import review_outage
from publication_budget import SECOND, bench
from registry_scope import RegistryRun
from review import encode
from test_audit import NODE
from test_registry_scope import arguments, capture, replica
from timeline import TimelineError

EPOCH, FINAL_S, WINDOW_S = 32, 790, 30
# Each change enters a block shortly after the coordinator can have sent it.
SLOTS = [*range(1, 22), 110, 196, 292]
LAST = 330
STAGES = ("setup", "N07b", "N07a", "N06")


class Fault(RuntimeError):
    pass


def spread(data):
    return json.loads(subprocess.check_output(
        NODE + ["experiments/bcp02-net-001-l/coordinator_chain.mjs"], cwd=ROOT, timeout=60,
        input=encode(dict(source={k: data[k] for k in ("start", "initial", "proofs", "calls")},
                          slots=SLOTS, last=LAST))))


class Model(Stand):
    """The operator's side. Counts every call and can fail any one of them."""

    def __init__(self, case, data, blocks):
        self.case, self.data, self.blocks = case, data, blocks
        self.start, self._ns, self.lab = data["start"], 0, None
        self.sent, self.calls, self.fail = [], {}, {}
        self.blocked = self.dropped = 0
        self.shut, self.busy_from, self.leaks = None, None, 0
        self.frames, self.labels = [], 0
        self.final_s, self.cases, self.playing, self.tamper = FINAL_S, None, None, {}
        self.chain = chain = replica(data)
        chain.points, chain.states, chain.el = chain.points[:1], {}, {hx(chain.points[0].block_hash):
            chain.el[hx(chain.points[0].block_hash)]}
        for k in range(EPOCH, LAST + 1, EPOCH):
            block = blocks[k-1]["block"]
            point = Checkpoint(100 + k, hexdata(block["hash"]), hexdata(block["stateRoot"]), self.start + 12*k)
            chain.points.append(point)
            chain.el[block["hash"]] = block
            chain.states[block["hash"]] = data["stages"][STAGES[sum(k >= s for s in SLOTS[21:])]]

    def __getattribute__(self, name):
        value = object.__getattribute__(self, name)
        if name in vars(Stand) and not name.startswith("_"):
            def counted(*args):
                n = self.calls[name] = self.calls.get(name, 0) + 1
                if self.fail.get(name) == n:
                    raise Fault("https://secret.invalid/key")
                return value(*args)
            return counted
        return value

    # One clock for the coordinator, the publisher and the three nodes.
    @property
    def ns(self):
        return self.lab.tick if self.lab else self._ns

    def wall(self):
        return self.start + self.ns // SECOND

    def monotonic(self):
        return self.lab.monotonic() if self.lab else self._ns / SECOND

    def sleep(self, seconds):
        if self.playing:
            for _ in range(round(seconds / TICK)):
                self.lab.tick += int(TICK * SECOND)
                self.cases.tick()
        elif self.lab:
            self.lab.tick += int(seconds * SECOND)
        else:
            self._ns += int(seconds * SECOND)

    def elapsed(self):
        return self.wall() - self.start

    # Chain access: the proof transport and the light client share the blocks.
    def batch(self, requests, timeout):
        self.case.assertGreater(timeout, 0)
        self.sleep(0.077)
        (method, params), = requests
        latest = min(self.elapsed() // 12, LAST)
        k = latest if params[0] == "latest" else int(params[0], 16) - 100
        self.case.assertLessEqual(k, latest)
        if k < 1:
            return [None]
        return [self.blocks[k-1]["receipts" if method == "eth_getBlockReceipts" else "block"]]

    def exchange(self, *args):
        self.sleep(0.02)
        if self.blocked:
            self.dropped += 1
            raise ConnectionError("dropped")
        opened = (self.elapsed() - self.final_s) // (12*EPOCH)
        self.chain.head = max(opened, 0)
        self.chain.syncing = (False if opened > 0 and self.elapsed() - self.final_s - opened*12*EPOCH < WINDOW_S
                              and opened != self.shut
                              and (self.busy_from is None or self.elapsed() < self.busy_from)
                              else {"currentBlock": "0x1"})
        return self.answer(*args)

    # Stand
    def recheck(self):
        return self.chain.points[0]

    def sign(self, call):
        row = self.data["calls"][len(self.sent)]
        self.case.assertEqual((call["stage"], call["data"]), (row["stage"], row["input"]))
        return hexdata(row["raw"]), row["nonce"]

    def send(self, signed):
        row = self.data["calls"][len(self.sent)]
        self.case.assertEqual(signed, hexdata(row["raw"]))
        self.sent.append(self.elapsed())
        return hexdata(row["hash"])

    def receipt(self, transaction):
        n = len(self.sent) - 1
        self.case.assertEqual(transaction, hexdata(self.data["calls"][n]["hash"]))
        if self.elapsed() <= 12*SLOTS[n]:
            return None
        return encode(self.blocks[SLOTS[n]-1]["receipts"][0])

    def publish(self, run):
        lab = self.case.enterContext(bench(registry=self.chain, registry_run=run))
        lab.epoch, lab.tick = self.start, self._ns
        self.lab, self.answer = lab, lab.exchange
        lab.exchange = self.exchange
        self.case.enterContext(patch("integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)))
        store = Store(":memory:", run.binding.fingerprint)
        self.case.addCleanup(store.close)
        self.cores, self.keys, self.links = {}, {}, {}
        for slot, (role, nft) in enumerate(zip("ARB", lab.scope.nfts, strict=True), 1):
            journal = BoundJournal(":memory:", run.binding.profile, nft)
            self.case.addCleanup(journal.close)
            self.keys[nft], self.links[nft] = signing(slot), mac(slot)
            self.cores[nft] = AdapterCore(lab.ports[role], journal, lab.scope, nft, mac(slot),
                                          decryption_key=encryption(slot))
        self.cases = self.open_cases(run, run_id=self.case.external["reviewed"]["run_id"],
                                     wall=self.wall, monotonic=self.monotonic)
        return lab.sender, lab.ports, LightAdapter(run.binding, store)

    def open_cases(self, run, **options):
        cases = CaseLab(self.lab.ports, self.lab.scope, **options)
        self.case.addCleanup(lambda: cases.stack and cases.stop())
        return cases

    def start_case(self, case):
        self.playing = case
        self.cases.start(case)

    def case_finished(self):
        return self.cases.done

    def stop_case(self):
        case, self.playing = self.playing, None
        return self.tamper.get(case, lambda *evidence: evidence)(*self.cases.stop())

    def clock(self):
        return dict(now=self.wall(), monotonic=self.monotonic(), clock_trusted=True)

    def receive(self, src, dst, frame):
        target = b"\xff"*6 if frame.kind == 1 else self.links[dst]
        result = self.cores[dst].receive(ethernet(target, self.links[src], frame.encode()), **self.clock())
        self.frames.append(result.action)
        return result

    def session(self, state, src, dst, label):
        first, second = state.nodes[src], state.nodes[dst]
        cp, nonce = state.checkpoint, h(f"{label}:{src}:{dst}")
        hello = build.hello(state.profile, src, first.epoch, nonce, cp, first.roles, self.links[src], self.keys[src])
        self.cores[src].sent_hello(hello, **self.clock())
        self.receive(src, dst, hello)
        transcript = (uint(src, 32) + uint(dst, 32) + uint(first.epoch, 8) + uint(second.epoch, 8)
                      + nonce + h(f"reply:{label}:{src}:{dst}") + self.links[src] + self.links[dst] + cp.encode()
                      + bytes((first.roles, second.roles, 0, 0)) + uint(self.wall()+200, 8))
        challenge = build.handshake(state.profile, 2, transcript, self.keys[dst])
        self.cores[dst].sent_challenge(challenge, **self.clock())
        self.receive(dst, src, challenge)
        confirm = build.handshake(state.profile, 3, transcript, self.keys[src])
        self.cores[src].sent_confirm(confirm, **self.clock())
        self.receive(src, dst, confirm)
        return confirm.fields["session"]

    def probe(self, stage, state):
        scope, wire = self.lab.scope, state.profile
        a, r, b = scope.nfts
        ar, ra, rb, br = scope.edges
        ab, ba = scope.connections
        self.labels += 1
        label = f"{stage} {self.labels}"
        left = self.session(state, a, r, label)
        path, edges = (a, r, b), tuple((e, state.edges[e].version) for e in (ar, rb))
        common = dict(issued=self.wall(), expires=self.wall()+60)
        if stage == "N06":
            # The route is already closed. Build the packet without the sender's own policy check.
            frame = build.packet(wire, 5, state.checkpoint, state.nodes[a], state.nodes[b], state.connections[ab],
                h("message "+label), h("data "+label), b"negative only", path, edges, left, 1, 0,
                self.keys[a], self.keys[a], X25519PublicKey.from_public_bytes(state.nodes[b].encryption_key), **common)
            return ethernet(self.links[r], self.links[a], frame.encode())
        data = self.cores[a].prepare_data(plaintext=label.encode(), path=path, edges=edges, connection=ab,
            session=left, sequence=1, message=h("message "+label), packet_id=h("data "+label), key=self.keys[a],
            expires=common["expires"], **self.clock())
        if stage == "N07a":
            return ethernet(self.links[r], self.links[a], data.encode())
        right = self.session(state, r, b, label)
        onward = build.rewrap(self.receive(a, r, data).frame, right, 1, 1, self.keys[r])
        delivered = self.receive(r, b, onward)
        self.case.assertEqual(delivered.disposition, "NEW")
        digest = delivered.frame.fields["request_hash"]
        receipt = build.packet(wire, 6, state.checkpoint, state.nodes[b], state.nodes[a], state.connections[ba],
            h("message "+label), h("receipt "+label), build.receipt_plaintext(a, h("message "+label), digest, 1),
            (b, r, a), tuple((e, state.edges[e].version) for e in (br, ra)), right, 1, 0, self.keys[b], self.keys[b],
            X25519PublicKey.from_public_bytes(state.nodes[a].encryption_key), request_hash=digest, **common)
        return ethernet(self.links[r], self.links[b], receipt.encode())

    def relay(self):
        return self.cores[self.lab.scope.nfts[1]]

    def emitted(self):
        self.leaked = getattr(self, "leaked", 0) + self.leaks
        return len(self.frames) + self.leaked

    def clock_trusted(self):
        return True

    def rules(self):
        return h("rules with barrier" if self.blocked else "rules")

    def raise_barrier(self):
        self.blocked = True

    def counters(self):
        return dict(blocked_packets=self.dropped, emitted_frames=0, replacement_ids=0)

    def lower_barrier(self):
        self.blocked = False

    def reachable(self):
        return not self.blocked, not self.blocked


class CoordinatorRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = capture("--witness")
        cls.blocks = spread(cls.data)
        # One permit and one clock schedule: until its fault, every scenario repeats the
        # same Node checks byte for byte. Run each distinct check once and reuse its answer.
        args = arguments(cls.data, replica(cls.data), budget=1050)
        cls.external = {k: args[k] for k in ("envelope", "reviewed", "public_key", "wallets", "keys")}
        run, answers = subprocess.run, {}

        def once(command, **options):
            if command[0] != "node":  # linux_trial.py also runs system commands
                return run(command, **options)
            key = tuple(command), options["input"]
            if key not in answers:
                result = run(command, **options)
                if result.returncode:
                    return result
                answers[key] = result
            return answers[key]

        cls.enterClassContext(patch("subprocess.run", once))

    def prepare(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stand = Model(self, self.data, self.blocks)
        return self.coordinator(self.stand)

    def coordinator(self, stand):
        coordinator = Coordinator(self.root, binding=stand.chain.binding, stand=stand, wall=stand.wall,
                                  monotonic=stand.monotonic, sleep=stand.sleep, transport=stand, **self.external)
        self.addCleanup(coordinator._close)
        return coordinator

    def file(self, name):
        return (self.root / (name + ".jsonl")).read_bytes()

    def test_full_order(self):
        coordinator = self.prepare()
        result = coordinator.run()
        self.assertEqual((result["outcome"], len(self.stand.sent)), ("COMPLETED", 24))
        self.assertEqual(json.loads(self.file("end")), result)

        # Everything below is recomputed from the files and the detached values.
        raw, tip = self.file("public-fixture"), bytes.fromhex(result["journal_tip"])
        self.assertEqual(len(check_copy(raw, tip)), 53)
        reports = [self.file("report-" + stage) for stage in STAGES]
        observations = [(point, bytes.fromhex(row["sha256"])) for (point, _), row in
                        zip(coordinator.delivery.reports, result["reports"], strict=True)]
        closed = audit(raw, self.file("proofs-N06"), tip=tip, checked=self.stand.chain.points[0],
                       observations=observations, submissions=[bytes.fromhex(t) for t in result["submissions"]],
                       binding=self.stand.chain.binding.fingerprint, **self.external)
        self.assertEqual((closed["calls"], closed["stages"]), (24, 4))
        outage, = self.root.glob("n08-*.jsonl")
        self.assertEqual(review_outage(outage.read_bytes(), bytes.fromhex(result["outage_tip"]), journal=raw,
                                       journal_tip=tip, reports=reports),
                         dict(phase="finished", failure=None, first_answer="STATE_UNAVAILABLE",
                              recovery_verified=True))
        rows = [json.loads(record) for record in reports]
        self.assertEqual([(r["kind"], r["reason"], r["forbidden_frames"]) for r in rows[1:]],
                         [(6, "POLICY_DENIED", 0), (5, "POLICY_DENIED", 0), (5, "KEY_REVOKED", 0)])
        # Finality passed the receipt block, and the state was refreshed in between.
        for before, row in zip(rows, rows[1:]):
            point = Checkpoint(*self.point(row["checkpoint"]))
            self.assertGreater(point.number, row["inclusion_height"])
            self.assertNotEqual(row["prior_checkpoint"], before["checkpoint"])
        self.assertEqual(result["barrier"], "lowered")
        self.assertLessEqual(self.stand.calls["probe"], 12)
        self.assertEqual({p.name for p in self.root.iterdir()},
                         {"public-fixture.jsonl", "end.jsonl", outage.name,
                          *(f"{kind}-{stage}.jsonl" for kind in ("report", "proofs") for stage in STAGES),
                          *(f"case-{case}.jsonl" for case in BASE)})

        # The ten cases ran after setup was recorded and before the N07b reservation, on one unchanged state.
        self.assertEqual([row["case"] for row in result["cases"]], list(BASE))
        setup_tip = sha256(raw.splitlines(keepends=True)[43]).hexdigest()
        cases = [self.file("case-" + case) for case in BASE]
        for case, row in zip(cases, result["cases"], strict=True):
            self.assertEqual(dict(review_case(case), sha256=sha256(case).hexdigest()), row)
            record = json.loads(case)
            self.assertEqual((record["journal"], record["checkpoints"]), (setup_tip, [rows[0]["checkpoint"]]))
            self.assertLessEqual(record["finished_ms"], rows[1]["reserved_ms"])
        probes = self.stand.calls["probe"]
        self.assertLessEqual(sum(row["originals"] for row in result["cases"]) + probes, 40)
        self.assertLessEqual(sum(row["data_attempts"] for row in result["cases"]) + probes, 120)

    def stopped(self, error, *, sends, step, reports, setup=None, message="", stopped_nodes=True):
        """The first failure ends the run, keeps the files and blocks every later call."""
        with self.subTest(step=step, error=error.__name__):
            coordinator = self.prepare()
            if setup is not None:
                setup(self.stand)
            with self.assertRaisesRegex(error, message):
                coordinator.run()
            self.assertEqual(self.stand.calls.get("send", 0), sends)
            end = json.loads(self.file("end"))
            self.assertEqual((end["outcome"], end["error"], end["step"]), ("STOPPED", error.__name__, step))
            self.assertEqual(len(end["reports"]), reports)
            rows = check_copy(self.file("public-fixture"), bytes.fromhex(end["journal_tip"]))
            self.assertEqual([r["transaction"] for r in rows if r["event"] == "reserve"], end["submissions"])
            self.assertEqual(sum(r["event"] == "observed" for r in rows), reports)
            if stopped_nodes:
                self.assertIsNone(self.stand.playing)
            for row in end["reports"]:
                self.assertTrue(self.file("report-" + row["stage"]))
            self.assertFalse([p for p in self.root.iterdir() if b"secret" in p.read_bytes()])
            before = {p.name: p.read_bytes() for p in self.root.iterdir()}
            self.assertIsNone(coordinator.slot._fd)
            with self.assertRaisesRegex(ValueError, "used coordinator"):
                coordinator.run()
            again = Model(self, self.data, self.blocks)
            with self.assertRaises(FileExistsError):
                self.coordinator(again).run()
            self.assertEqual(again.sent, [])
            self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)
            self.assertFalse(self.stand.blocked)
            return end

    def fault(self, name, number, **expected):
        return self.stopped(Fault, setup=lambda stand: stand.fail.update({name: number}), **expected)

    def test_failed_contract_check_claims_nothing(self):
        coordinator = self.prepare()
        self.stand.fail["recheck"] = 1
        with self.assertRaises(Fault):
            coordinator.run()
        self.assertEqual((list(self.root.iterdir()), self.stand.sent), ([], []))

    def test_any_operator_failure_during_setup_stops_there(self):
        self.fault("sign", 1, sends=0, step="setup call 1", reports=0)
        self.fault("send", 1, sends=1, step="setup call 1", reports=0)
        self.fault("receipt", 1, sends=1, step="setup call 1", reports=0)
        self.fault("sign", 21, sends=20, step="setup call 21", reports=0)
        self.fault("send", 21, sends=21, step="setup call 21", reports=0)
        self.fault("publish", 1, sends=21, step="setup publication", reports=0)

    def test_wrong_outcome_of_any_base_case_blocks_n07b(self):
        for case in BASE:
            def one_event_short(events, *rest, case=case):
                """Drop the last refusal, completion or unknown outcome: the case has not met its rule."""
                decisive = "UNKNOWN" if case in ("N02", "N11") else "REJECT" if case[0] == "N" else "COMPLETED"
                if case == "N05":
                    return [e for e in events if e.get("disposition") != "DUPLICATE"], *rest
                return [e for e in events if e["decision"] != decisive], *rest

            end = self.stopped(ValueError, message=case, sends=21, reports=1, step=case,
                               setup=lambda stand: stand.tamper.update({case: one_event_short}))
            done = BASE[:BASE.index(case)]
            self.assertEqual([row["case"] for row in end["cases"]], list(done))
            # The refused evidence is on disk, and a reviewer reaches the same refusal.
            with self.assertRaisesRegex(ValueError, case):
                review_case(self.file("case-" + case))
            self.assertEqual({p.name for p in self.root.glob("case-*")}, {f"case-{c}.jsonl" for c in (*done, case)})

    def test_any_operator_failure_during_a_base_case_stops_the_nodes(self):
        base = dict(sends=21, reports=1)
        self.fault("start_case", 1, step="P01", **base)
        self.fault("case_finished", 1, step="P01", **base)
        self.fault("start_case", 10, step="N11", **base)
        for number, case in ((1, "P01"), (4, "N02")):
            self.stopped(Fault, setup=lambda stand: stand.fail.update(stop_case=number), step=case,
                         stopped_nodes=False, **base)
            self.assertIsNone(json.loads(self.file("case-" + case))["events"])

    def test_unfinished_base_case_ends_after_90_seconds(self):
        def endless(stand):
            finished = object.__getattribute__(stand, "case_finished")
            stand.case_finished = lambda: finished() and stand.playing != "N03"
        self.stopped(ValueError, message="case deadline", setup=endless, sends=21, reports=1, step="N03")
        record = json.loads(self.file("case-N03"))
        self.assertIsNone(record["finished_ms"])
        self.assertTrue(record["events"])
        self.assertTrue(90_000 < record["closed_ms"] - record["started_ms"] < 92_000)

    def test_interrupted_base_case_keeps_its_evidence(self):
        def interrupt(stand):
            def finished():
                if stand.playing == "N02" and stand.cases.relay_stopped:
                    raise KeyboardInterrupt
                return stand.cases.done
            stand.case_finished = finished
        self.stopped(KeyboardInterrupt, setup=interrupt, sends=21, reports=1, step="N02")
        self.assertTrue(json.loads(self.file("case-N02"))["relay_stopped"])

    def test_newer_finalized_point_during_a_base_case(self):
        # The second window opens while N02 waits for its bounded outcomes.
        def sooner(stand):
            stand.final_s = 460
            stand.fail["sign"] = 22
        end = self.stopped(Fault, setup=sooner, sends=21, reports=1, step="N07b signature")
        points = {row["case"]: json.loads(self.file("case-" + row["case"]))["checkpoints"] for row in end["cases"]}
        self.assertEqual({case for case, seen in points.items() if len(seen) == 2}, {"N02"})
        self.assertEqual((points["P01"][-1], points["N03"][0]), tuple(points["N02"]))

    def test_any_operator_failure_during_a_change_stops_there(self):
        for index, stage in enumerate(STAGES[1:], 1):
            self.fault("sign", 21+index, sends=20+index, step=stage+" signature", reports=index)
            self.fault("send", 21+index, sends=21+index, step=stage+" submission", reports=index)
            self.fault("emitted", 2*index, sends=21+index, step=stage+" refusal", reports=index)
        self.fault("probe", 1, sends=22, step="N07b finality", reports=1)
        self.fault("relay", 1, sends=22, step="N07b refusal", reports=1)

    def test_outage_failures_keep_the_first_error_and_take_the_barrier_down(self):
        whole = dict(sends=24, reports=4)
        end = self.fault("rules", 1, step="N08 baseline", **whole)
        self.assertEqual((end["barrier"], self.stand.calls.get("raise_barrier")), ("never raised", None))
        # A row without counters fails the N08 rules, so the timeline names the reason.
        for name, number, step, error in (
                ("raise_barrier", 1, "N08 barrier", Fault), ("counters", 1, "N08 required read", TimelineError),
                ("counters", 2, "N08 expiry", TimelineError), ("reachable", 1, "N08 cleanup", TimelineError)):
            end = self.stopped(error, setup=lambda stand: stand.fail.update({name: number}), step=step, **whole)
            self.assertEqual((end["barrier"], self.stand.calls["lower_barrier"]), ("lowered", 1))
            self.assertEqual(self.outage_events(end)[-1], "restored")

    def outage_events(self, end):
        path, = self.root.glob("n08-*.jsonl")
        return [row["event"] for row in check_copy(path.read_bytes(), bytes.fromhex(end["outage_tip"]))]

    def test_interrupted_outage_still_takes_the_barrier_down(self):
        def interrupt(stand):
            def half_raised():
                stand.blocked = True
                raise KeyboardInterrupt
            stand.raise_barrier = half_raised
        end = self.stopped(KeyboardInterrupt, setup=interrupt, sends=24, reports=4, step="N08 barrier")
        self.assertEqual((end["barrier"], self.outage_events(end)), ("lowered", ["baseline", "restored"]))

    def test_barrier_that_blocks_nothing_is_not_a_result(self):
        def open_barrier(stand):
            stand.raise_barrier = lambda: None
        end = self.stopped(TimelineError, message="first outage read returned data", setup=open_barrier,
                           sends=24, reports=4, step="N08 required read")
        self.assertEqual(end["timeline"]["failure"], "first outage read returned data")

    def test_barrier_left_up_is_reported(self):
        coordinator = self.prepare()
        self.stand.fail["lower_barrier"] = 1
        with self.assertRaisesRegex(ValueError, "firewall differs"):
            coordinator.run()
        end = json.loads(self.file("end"))
        self.assertEqual((end["outcome"], end["step"], end["barrier"]), ("STOPPED", "N08 cleanup", "unconfirmed"))
        self.assertTrue(self.stand.blocked)

    def test_wrong_acknowledgement_or_receipt_blocks_the_next_call(self):
        def other_hash(stand):
            send = object.__getattribute__(stand, "send")
            stand.send = lambda signed: send(signed)[::-1]
        self.stopped(ValueError, message="unconfirmed dispatch", setup=other_hash, sends=1, reports=0,
                     step="setup call 1")

        def other_receipt(stand):
            stand.receipt = lambda tx: encode(self.blocks[1]["receipts"][0])
        self.stopped(ValueError, message="invalid signed registry", setup=other_receipt, sends=1, reports=0,
                     step="setup call 1")

    def test_forwarding_after_the_change_blocks_the_next_call(self):
        self.stopped(TimelineError, message="forbidden forwarding", setup=lambda stand: setattr(stand, "leaks", 1),
                     sends=22, reports=1, step="N07b refusal")

    def test_window_closing_before_publication_ends_the_run(self):
        # The proof is bound to one finalized point. The next window has another one. It opens
        # within the 1500 s finality limit here, so the mismatch ends the run and not the limit.
        supply = RegistryRun.supply

        def closing(run, **evidence):
            supply(run, **evidence)
            if run.stage == "setup":
                self.stand.shut = (self.stand.elapsed() - self.stand.final_s) // (12*EPOCH)

        with patch.object(RegistryRun, "supply", closing):
            self.stopped(Reject, message="STATE_CONFLICT", sends=22, reports=1, step="N07b finality")

    def test_missed_windows_let_the_state_expire(self):
        end = self.stopped(Reject, message="STATE_STALE", setup=lambda stand: setattr(stand, "busy_from", 1250),
                           sends=22, reports=1, step="N07b finality")
        self.assertEqual(end["code"], "STATE_STALE")

    def test_report_is_on_disk_before_the_journal_cites_it(self):
        create = _create

        for lost, sends, step in (("case-N04", 21, "N04"), ("report-N07b", 22, "N07b refusal")):
            def full(directory, name):
                if name == lost:
                    raise OSError("no space")
                return create(directory, name)

            with patch("coordinator._create", full):
                self.stopped(OSError, sends=sends, reports=1, step=step)

    def point(self, value):
        point = next(p for p in self.stand.chain.points if p.encode().hex() == value)
        return point.number, point.block_hash, point.state_root, point.timestamp


if __name__ == "__main__":
    unittest.main()
