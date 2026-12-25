"""Run the coordinator's whole order through live_stand.py against the local chain.

Real here: the permit check, one-shot sending, state pipes, spools, stores, probe
nodes, the barrier logic and, in the full order, separate node processes. Fakes:
the signer, both HTTP exchanges, nft, the links and the clock.
"""
from functools import partial
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adapters.bcp02.binding import Endpoint
from adapters.bcp02.codec import hexdata, hx
from audit import audit
from base_cases import BASE, COUNTS
from base_fixture import CaseLab
from bcp.wire import Reject
from decision import check_copy
from integration.bcp02.tests.cycle_fixture import encryption, signing
from lightclient.bcp02.light import LoopbackHTTP
from live_stand import CallRPC, LiveStand, SignerCommand, StandPlan
from outage_evidence import review_outage
from process_fixture import LocalCases
from publication_budget import Fixture
from timeline import TimelineError
from test_case_processes import whole_tree
import test_coordinator as whole
from test_n08_barrier import UID, FakeNft, fake
import test_registry_scope
from witness import WitnessHTTP

PLAN = StandPlan(UID, Endpoint("https://calls.invalid", b"c"*32), 3)
SECRETS = {role: dict(signing=signing(i).private_bytes_raw().hex(), encryption=encryption(i).private_bytes_raw().hex())
           for i, role in enumerate("ARB", 1)}


class LabCases(CaseLab):
    """The in-memory nodes behind the interface of LinuxCases."""

    def open(self, role=None, **options):  # CaseLab opens single nodes under this name
        if role is not None:
            super().open(role, **options)

    def finished(self):
        return self.done

    def quiet_frames(self):
        return 0

    def close(self, role=None):
        if role is not None:
            super().close(role)
        elif self.stack:
            self.stop()


class Processes(LocalCases):
    """Real node and capture processes on local sockets."""

    def open(self):  # the parent opened its captures at once
        pass


class LiveModel(whole.Model):
    """The local world of test_coordinator.py, with every Stand call answered by LiveStand."""
    processes = False

    def __init__(self, case, data, blocks):
        self.nft, self.queries, self.signed = FakeNft(), [], []
        super().__init__(case, data, blocks)
        self.answers = {}
        self.lab = lab = Fixture(0, 0, registry=self.chain)
        lab.epoch = self.start

        # The code and its immutable links are already there at the first point. Nothing is registered yet.
        self.chain.states[hx(self.chain.points[0].block_hash)] = data["stages"]["setup"]

        def answer(*args):
            if not self.sent and self.busy_from is None:
                # The run starts in an open window whose finalized point precedes every call.
                self.chain.head, self.chain.syncing = 0, False
            return lab.exchange(*args)
        self.answer = answer
        clock = SimpleNamespace(monotonic=lab.monotonic)
        for target, value in {
                "integration.bcp02.runtime.time": clock, "adapters.bcp02.reader.time": clock,
                "lightclient.bcp02.light.time": clock}.items():
            case.enterContext(patch(target, value))
        case.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        model = self
        case.enterContext(patch.object(LoopbackHTTP, "_exchange", lambda rpc, *args: model.loopback(rpc, *args)))
        case.enterContext(patch.object(CallRPC, "_exchange", lambda rpc, *args: model.calls_rpc(*args)))
        self.folder = Path(tempfile.mkdtemp()) / "stand"
        os.chmod(self.folder.parent, 0o711)
        case.addCleanup(whole_tree, self.folder.parent)
        self.live = self.create()
        case.addCleanup(self.live.close)

    def create(self, **changes):
        permit = {k: self.case.external[k] for k in ("envelope", "reviewed", "public_key", "wallets", "keys")}
        barrier, _ = fake(self.nft, reached=lambda host: not self.blocked)
        options = dict(permit, binding=self.chain.binding, plan=PLAN, secrets=SECRETS, signer=self.signer,
                       barrier=barrier, open_cases=self.open_cases, clock_check=lambda: True,
                       wall=self.wall, monotonic=self.monotonic, sleep=self.sleep)
        return LiveStand(**(dict(options, directory=self.folder) | changes))

    def open_cases(self, folder, **options):
        if self.processes:
            self.cases = Processes(folder, wall=self.wall, **options)
        else:
            self.cases = LabCases(self.live.ports, self.live.selection, run_id=options["run_id"], wall=self.wall,
                                  monotonic=self.monotonic)
        return self.cases

    @property
    def blocked(self):
        return self.nft.text is not None

    @blocked.setter
    def blocked(self, value):
        assert not value and self.nft.text is None

    # The two HTTP services and the operator's signer
    def loopback(self, rpc, method, path, body, timeout):
        if type(rpc) is not WitnessHTTP:
            return self.exchange(rpc, method, path, body, timeout)
        request, = json.loads(body)
        result, = self.batch([(request["method"], request["params"])], timeout)
        return [dict(jsonrpc="2.0", id=request["id"], result=result)]

    def exchange(self, *args):
        try:
            return super().exchange(*args)
        except ConnectionError:
            self.nft.packets = self.dropped
            raise Reject("STATE_UNAVAILABLE") from None  # as LoopbackHTTP reports Helios's error

    def included(self, n):
        return self.elapsed() > 12*whole.SLOTS[n]

    def calls_rpc(self, method, path, body, timeout):
        request = json.loads(body)
        name, params = request["method"], request["params"]
        self.queries.append(name)
        if name in self.answers:
            result = self.answers.pop(name)
            if isinstance(result, BaseException):
                raise result
        elif name == "eth_chainId":
            result = hex(11155111)
        elif name == "eth_getTransactionCount":
            done = len(self.sent) if params[1] == "pending" else sum(map(self.included, range(len(self.sent))))
            result = hex(sum(row["rpc"]["from"] == params[0] for row in self.data["calls"][:done]))
        elif name == "eth_sendRawTransaction":
            row = self.data["calls"][len(self.sent)]
            self.case.assertEqual(params, [row["raw"]])
            self.sent.append(self.elapsed())
            result = row["hash"]
            if self.lose == len(self.sent):
                raise Reject("STATE_UNAVAILABLE")
        else:
            n = len(self.sent) - 1
            self.case.assertEqual((name, params), ("eth_getTransactionReceipt", [self.data["calls"][n]["hash"]]))
            result = self.blocks[whole.SLOTS[n]-1]["receipts"][0] if self.included(n) else None
        return dict(jsonrpc="2.0", id=request["id"], result=result)

    lose = None

    def signer(self, request):
        row = self.data["calls"][len(self.sent)]
        self.case.assertEqual((request["data"], request["nonce"], request["stage"]),
                              (row["input"], row["nonce"], row["stage"]))
        self.case.assertEqual((request["gasLimit"], request["maxPriorityFeePerGas"]), ("50", "3"))
        self.signed.append(request["data"])
        return hexdata(row["raw"])

    # Every Stand call goes to the live stand. Model still counts it and can make it fail.
    def recheck(self):
        return self.live.recheck()

    def sign(self, call):
        return self.live.sign(call)

    def send(self, signed):
        return self.live.send(signed)

    def receipt(self, transaction):
        return self.live.receipt(transaction)

    def publish(self, run):
        return self.live.publish(run)

    def start_case(self, case):
        self.playing = case
        self.live.start_case(case)

    def case_finished(self):
        return self.live.case_finished()

    def stop_case(self):
        case, self.playing = self.playing, None
        return self.tamper.get(case, lambda *evidence: evidence)(*self.live.stop_case())

    def probe(self, stage, state):
        return self.live.probe(stage, state)

    def relay(self):
        return self.live.relay()

    def emitted(self):
        self.leaked = getattr(self, "leaked", 0) + self.leaks
        return self.live.emitted() + self.leaked

    def clock_trusted(self):
        return self.live.clock_trusted()

    def rules(self):
        return self.live.rules()

    def raise_barrier(self):
        return self.live.raise_barrier()

    def counters(self):
        return self.live.counters()

    def lower_barrier(self):
        return self.live.lower_barrier()

    def reachable(self):
        return self.live.reachable()


# Keep the parent's helpers and those of its tests that the operator's side can influence.
KEPT = {"test_any_operator_failure_during_setup_stops_there", "test_wrong_acknowledgement_or_receipt_blocks_the_next_call",
        "test_forwarding_after_the_change_blocks_the_next_call", "test_barrier_left_up_is_reported",
        "test_outage_failures_keep_the_first_error_and_take_the_barrier_down",
        "test_unfinished_base_case_ends_after_90_seconds"}


class LiveOrder(whole.CoordinatorRun):
    locals().update({name: None for name in dir(whole.CoordinatorRun)
                     if name.startswith("test_") and name not in KEPT})

    @classmethod
    def setUpClass(cls):
        plan = PLAN.sha256(whole.replica(whole.capture("--witness")).binding)
        with patch("test_registry_scope.inputs", partial(test_registry_scope.inputs, stand_plan_sha256=plan)):
            super().setUpClass()
        cls.enterClassContext(patch.object(whole, "Model", LiveModel))

    def test_full_order_with_separate_processes(self):
        with patch.object(LiveModel, "processes", True):
            coordinator = self.prepare()
            coordinator._transport = WitnessHTTP(self.stand.chain.binding.endpoint)
            result = coordinator.run()
        self.assertEqual((result["outcome"], result["barrier"], len(self.stand.sent)), ("COMPLETED", "lowered", 24))
        raw, tip = self.file("public-fixture"), bytes.fromhex(result["journal_tip"])
        self.assertEqual(len(check_copy(raw, tip)), 53)
        reports = [self.file("report-" + stage) for stage in whole.STAGES]
        observations = [(point, bytes.fromhex(row["sha256"])) for (point, _), row in
                        zip(coordinator.delivery.reports, result["reports"], strict=True)]
        closed = audit(raw, self.file("proofs-N06"), tip=tip, checked=self.stand.chain.points[0],
                       observations=observations, submissions=[bytes.fromhex(t) for t in result["submissions"]],
                       binding=self.stand.chain.binding.fingerprint, **self.external)
        self.assertEqual((closed["calls"], closed["stages"]), (24, 4))
        outage, = self.root.glob("n08-*.jsonl")
        self.assertEqual(review_outage(outage.read_bytes(), bytes.fromhex(result["outage_tip"]), journal=raw,
                                       journal_tip=tip, reports=reports),
                         dict(phase="finished", failure=None, first_answer="STATE_UNAVAILABLE", recovery_verified=True))
        self.assertEqual([(r["kind"], r["reason"], r["forbidden_frames"]) for r in map(json.loads, reports[1:])],
                         [(6, "POLICY_DENIED", 0), (5, "POLICY_DENIED", 0), (5, "KEY_REVOKED", 0)])
        self.assertEqual({row["case"]: (row["originals"], row["deliveries"], row["worker_rows"])
                          for row in result["cases"]}, COUNTS)
        # Each submission left once, with its own signature. Receipts were asked for at most every three seconds.
        stand = self.stand
        self.assertEqual((stand.queries.count("eth_sendRawTransaction"), len(stand.signed)), (24, 24))
        self.assertLess(stand.queries.count("eth_getTransactionReceipt"), 24*8)
        # The files of the run hold neither wallet nor node keys. The stand's own folder is closed to node users.
        secret = [bytes.fromhex(v) for pair in SECRETS.values() for v in pair.values()]
        for path in self.root.iterdir():
            self.assertFalse([k for k in secret if k in path.read_bytes() or k.hex().encode() in path.read_bytes()])
        self.assertEqual([oct((stand.folder / name).stat().st_mode & 0o777) for name in ("", "coordinator", "nodes")],
                         ["0o711", "0o700", "0o711"])
        stand.live.close()
        self.assertIsNone(stand.nft.text)
        with self.assertRaisesRegex(ValueError, "closed"):
            stand.live.recheck()

    def test_lost_answer_uses_up_the_slot(self):
        """The RPC took the bytes, the answer never came. For a setup call and for a change."""
        for number, step, reports in ((3, "setup call 3", 0), (22, "N07b submission", 1)):
            self.stopped(Reject, setup=lambda stand: setattr(stand, "lose", number), sends=number, step=step,
                         reports=reports)
            stand = self.stand
            self.assertEqual((len(stand.sent), stand.queries.count("eth_sendRawTransaction")), (number, number))
            # Even without the coordinator the stand neither repeats the call nor signs the next one.
            for action in (lambda: stand.live.send(hexdata(stand.data["calls"][number-1]["raw"])),
                           lambda: stand.live.sign({}), lambda: stand.live.receipt(b"x"*32)):
                with self.assertRaises(ValueError):
                    action()
            self.assertEqual(stand.queries.count("eth_sendRawTransaction"), number)

    def test_a_kill_between_commit_and_answer_leaves_no_barrier(self):
        def ambiguous(stand):
            stand.nft.fail = "after commit"
        end = self.stopped(subprocess.TimeoutExpired, setup=ambiguous, sends=24, reports=4, step="N08 barrier")
        self.assertEqual((end["barrier"], self.stand.nft.text), ("lowered", None))

    def test_barrier_that_blocks_nothing_is_not_a_result(self):
        """The table is there, but Helios still reaches its upstreams."""
        with patch.object(LiveModel, "blocked", False):
            end = self.stopped(TimelineError, message="first outage read returned data", sends=24, reports=4,
                               step="N08 required read")
        self.assertEqual((end["timeline"]["failure"], end["barrier"], self.stand.nft.text),
                         ("first outage read returned data", "lowered", None))

    def test_free_checks_come_before_the_first_claim(self):
        def early(change, error):
            coordinator = self.prepare()
            change(self.stand)
            with self.assertRaises(error):
                coordinator.run()
            self.assertEqual((list(self.root.iterdir()), self.stand.sent, self.stand.signed), ([], [], []))

        early(lambda s: s.answers.update(eth_chainId="0x1"), Reject)
        early(lambda s: setattr(s.live, "clock_check", lambda: False), ValueError)
        early(lambda s: setattr(s.live.barrier, "listeners", lambda port: {0}), ValueError)
        early(lambda s: setattr(s, "busy_from", -10**6), Reject)
        early(lambda s: setattr(s.live, "wall", lambda: s.start + 5000), ValueError)

    def test_foreign_use_of_the_wallet_stops_before_signing(self):
        self.stopped(ValueError, message="pending", sends=0, step="setup call 1", reports=0,
                     setup=lambda s: s.answers.update(eth_getTransactionCount="0x5"))
        self.assertEqual(self.stand.signed, [])

        def used(stand):
            sign = object.__getattribute__(stand, "sign")

            def later(call):
                if len(stand.sent) == 1:
                    stand.answers.update(eth_getTransactionCount="0x9")
                return sign(call)
            stand.sign = later
        self.stopped(ValueError, message="elsewhere", sends=1, step="setup call 2", reports=0, setup=used)
        self.assertEqual(len(self.stand.signed), 1)

    def test_no_permit_no_stand(self):
        self.prepare()
        stand = self.stand
        reviewed, envelope = self.external["reviewed"], self.external["envelope"]
        other = StandPlan(UID, PLAN.calls, 4)
        swapped = dict(SECRETS, A=SECRETS["B"])
        forged = json.loads(envelope)
        forged["signature"] = "A"*86 + "=="
        for name, changes in dict(
                unsigned=dict(envelope=json.dumps(forged).encode()), empty=dict(envelope=b""),
                other_owner=dict(public_key=bytes(31) + b"\1"), other_terms=dict(reviewed=dict(reviewed, max_gas_per_call=51)),
                early=dict(wall=lambda: reviewed["not_before"] - 1), late=dict(wall=lambda: reviewed["setup_deadline"]),
                other_plan=dict(plan=other), root_helios=dict(plan=StandPlan(0, PLAN.calls, 3)),
                other_keys=dict(secrets=swapped)).items():
            with self.subTest(name):
                folder = stand.folder.parent / name
                with self.assertRaises(Exception):
                    stand.create(directory=folder, **changes)
                self.assertFalse(folder.exists())
        self.assertEqual((stand.queries, stand.signed, stand.nft.commands), ([], [], []))
        with self.assertRaises(FileExistsError):
            stand.create()


class Pieces(unittest.TestCase):
    def test_signer_command(self):
        def signer(code):
            return SignerCommand([sys.executable, "-I", "-c", code])
        echo = signer("import json,sys; print('0x' + bytes([json.load(sys.stdin)['nonce']]).hex())")
        self.assertEqual(echo(dict(nonce=7)), b"\7")
        for code in ("raise SystemExit(1)", "print('07')"):
            with self.assertRaises((ValueError, Reject)):
                signer(code)({})

    def test_calls_rpc_refuses_everything_else(self):
        rpc, bodies = CallRPC(PLAN.calls), []

        def answer(**fields):
            return lambda self, method, path, body, timeout: bodies.append(body) or dict(
                dict(jsonrpc="2.0", id=self._id, result="0x1"), **fields)
        with patch.object(CallRPC, "_exchange", answer()):
            self.assertEqual(rpc.call("eth_chainId"), "0x1")
            for method in ("eth_sendTransaction", "eth_call", "personal_sign"):
                with self.assertRaises(Reject):
                    rpc.call(method)
        self.assertEqual(len(bodies), 1)
        for fields in (dict(id=99), dict(error=dict(code=-32000)), dict(jsonrpc="1.0")):
            with patch.object(CallRPC, "_exchange", answer(**fields)), self.assertRaises(Reject):
                rpc.call("eth_chainId")

    def test_a_playing_case_is_served_during_the_sleep(self):
        clock, steps = [0.0], []
        stand = LiveStand.__new__(LiveStand)
        stand.monotonic = lambda: clock[0]
        stand._pause = lambda s: clock.__setitem__(0, clock[0] + s)
        stand.cases = SimpleNamespace(step=lambda: steps.append(clock[0]))
        stand.playing = None
        stand.sleep(0.25)
        self.assertEqual((steps, clock), ([], [0.25]))
        stand.playing = "P01"
        stand.sleep(0.25)
        self.assertGreater(len(steps), 100)
        self.assertAlmostEqual(clock[0], 0.5, places=2)


if __name__ == "__main__":
    unittest.main()
