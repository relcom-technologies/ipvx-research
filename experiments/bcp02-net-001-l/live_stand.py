"""The coordinator's Stand for the real stand: signer, one-shot sending, state, probes, cases and N08.

Constructing it requires the owner's signed permit for exactly this plan and
these node keys, inside its time window. Without one nothing is opened, created
or asked. It has never run on a stand: the tests give it a local chain and
fakes for the signer, the RPC, nftables and the links.

Private wallet keys never enter this process. An operator's program signs.
Close it after the run, also after a failure: `with LiveStand(...) as stand`.
"""
from contextlib import ExitStack, closing
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from adapters.bcp02.binding import Endpoint
from adapters.bcp02.codec import CHAIN_ID, hexdata, quantity
from adapters.bcp02.rpc import PinnedHTTPS
from adapters.bcp02.store import Store
from audit import registry_plan
from bcp.wire import require
from coordinator import Stand
from integration.bcp02.journal import BoundJournal
from lightclient.bcp02.light import LightAdapter
from linux_stand import UIDS, LinuxCases
from n08_barrier import SECONDS as BARRIER_SECONDS, TABLE, Barrier
from probe_nodes import ProbeNodes
from reader import PROBE_SECONDS, recheck_deployment
from review import encode, need, review
from runners.bcp02.common import private_json, run_id
from runners.bcp02.stand import NS
from snapshots import SnapshotPort
from state_pipe import Publisher, publication_fds
from state_spool import TapPort

CALLS = {"eth_chainId", "eth_getTransactionCount", "eth_sendRawTransaction", "eth_getTransactionReceipt"}
CALL_SECONDS, SIGN_SECONDS, RECEIPT_SECONDS = 5.0, 10, 3
# A light-client window opens about every 384 s. Allow for two missed ones.
WINDOW_SECONDS = 1200
TICK = 0.002
CLOCK_ERROR_US, STA_UNSYNC, TIME_ERROR = 5_000_000, 0x40, 5


@dataclass(frozen=True)
class StandPlan:
    """What the permit's stand_plan_sha256 stands for, beside the constants of the code."""
    helios_uid: int
    calls: Endpoint          # execution RPC for nonces, the 24 submissions and provisional receipts
    priority_fee_wei: int

    def sha256(self, binding):
        need(type(self.helios_uid) is int and self.helios_uid > 0 and self.helios_uid not in UIDS.values(),
             "Helios needs its own user")
        need(type(self.calls) is Endpoint and type(self.priority_fee_wei) is int and self.priority_fee_wei > 0,
             "stand plan")
        return sha256(encode(dict(
            format="ipvx-net-001-l-stand-1", helios_uid=self.helios_uid, node_uids=UIDS, namespaces=NS,
            calls=dict(url=self.calls.url, certificate_sha256=self.calls.certificate_sha256.hex()),
            priority_fee_wei=self.priority_fee_wei, helios=binding.endpoint.url,
            upstreams=[binding.execution_rpc, binding.consensus_rpc],
            barrier=dict(table=TABLE, seconds=BARRIER_SECONDS)))).hexdigest()


class CallRPC(PinnedHTTPS):
    """Four methods of one certificate-pinned RPC. One request, one attempt, no redirect.

    Nothing it answers is trusted as state. A receipt is provisional until the
    stage's inclusion proof, and the signed bytes were checked before they came here.
    """

    def call(self, method, *params):
        require(method in CALLS, "STATE_UNAVAILABLE")
        self._id += 1
        reply = self._exchange("POST", "/", encode(dict(jsonrpc="2.0", id=self._id, method=method, params=params)),
                               CALL_SECONDS)
        require(type(reply) is dict and reply.get("jsonrpc") == "2.0" and type(reply.get("id")) is int
                and reply["id"] == self._id and "error" not in reply and "result" in reply, "STATE_UNAVAILABLE")
        return reply["result"]


class SignerCommand:
    """The operator's program: the unsigned fields as JSON on stdin, 0x-prefixed signed bytes on stdout."""

    def __init__(self, argv):
        self.argv = tuple(argv)

    def __call__(self, request):
        done = subprocess.run(self.argv, input=encode(request), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=SIGN_SECONDS)
        need(done.returncode == 0 and len(done.stdout) <= 262200, "signer refused")
        return hexdata(done.stdout.decode("ascii").strip())


def kernel_clock():
    """The kernel says it is synchronized and bounds its own error by the protocol's five seconds."""
    timex = ctypes.create_string_buffer(256)  # modes = 0 only reads
    state = ctypes.CDLL(None, use_errno=True).adjtimex(timex)
    _, _, _, error, _, status = struct.unpack_from("i4xqqqqi", timex)
    return 0 <= state < TIME_ERROR and not status & STA_UNSYNC and 0 <= error <= CLOCK_ERROR_US


def check_node_keys(secrets, public):
    """The three private pairs must be the ones the permit's registry plan registers."""
    need(set(secrets) == set("ARB") and all(set(pair) == {"signing", "encryption"} for pair in secrets.values()),
         "node keys")
    for role, pair in secrets.items():
        derived = ["0x" + kind.from_private_bytes(bytes.fromhex(pair[name])).public_key().public_bytes_raw().hex()
                   for name, kind in (("signing", Ed25519PrivateKey), ("encryption", X25519PrivateKey))]
        need(derived == list(public[role]), "node keys differ from the registry plan")


class LiveStand(Stand):
    """directory is created here. secrets = {role: {signing, encryption}} are hex private node keys."""

    def __init__(self, directory, envelope, *, reviewed, public_key, binding, wallets, keys, plan, secrets, signer,
                 barrier=None, open_cases=LinuxCases, clock_check=kernel_clock,
                 wall=time.time, monotonic=time.monotonic, sleep=time.sleep):
        self._closed = True  # until everything below has been accepted
        self._permit = dict(envelope=envelope, reviewed=dict(reviewed), public_key=public_key)
        self.wall, self.monotonic, self._pause = wall, monotonic, sleep
        self._review()
        self.reviewed, self.binding, self.plan = dict(reviewed), binding, plan
        run_id(self.reviewed["run_id"])
        need(plan.sha256(binding) == self.reviewed["stand_plan_sha256"], "stand plan differs from the permit")
        need(binding.fingerprint.hex() == self.reviewed["light_binding_sha256"], "light binding")
        need(sha256(encode(registry_plan(self.reviewed["run_id"], wallets, keys))).hexdigest()
             == self.reviewed["registry_plan_sha256"], "registry plan")
        need(plan.priority_fee_wei <= self.reviewed["max_fee_per_gas_wei"], "priority fee")
        check_node_keys(secrets, keys)
        self.secrets, self.signer, self.clock_check, self._open_cases = secrets, signer, clock_check, open_cases
        self.rpc = CallRPC(plan.calls)
        upstreams = [(url.hostname, url.port or 443) for url in
                     map(urlsplit, (binding.execution_rpc, binding.consensus_rpc))]
        self.barrier = Barrier(plan.helios_uid, upstreams, endpoint_port=urlsplit(binding.endpoint.url).port) \
            if barrier is None else barrier
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700)
        os.chmod(self.directory, 0o711)  # node users pass through it to their own folders
        self.private = self.directory / "coordinator"
        self.private.mkdir(mode=0o700)
        self._stack = ExitStack()
        self._closed = False
        self._nonces, self._asked = {}, None
        # One call at a time: signed bytes wait in _ready, then _open_call lasts until its receipt.
        self._ready, self._open_call, self._transaction = None, False, None
        self.sends = self._captured = 0
        self.cases = self.probes = self.playing = self._before = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        """Barrier first, then nodes, namespaces, pipes and stores. Every step is tried; the first error is raised."""
        if self._closed:
            return
        self._closed, self._ready = True, None
        self._stack.callback(self.barrier.down)
        self._stack.close()

    def _review(self):
        review(**self._permit, now=int(self.wall()))

    def _now(self):
        return dict(now=int(self.wall()), monotonic=self.monotonic(), clock_trusted=self.clock_trusted())

    def clock_trusted(self):
        return self.clock_check() is True

    def sleep(self, seconds):
        """The coordinator's sleep. A playing case must be served more often than the coordinator looks."""
        end = self.monotonic() + seconds
        while self.playing and self.monotonic() < end:
            self.cases.step()
            self._pause(TICK)
        if (rest := end - self.monotonic()) > 0:
            self._pause(rest)

    # Before the first payment

    def _store(self, name):
        return self._stack.enter_context(closing(Store(str(self.private / (name + ".sqlite")),
                                                       self.binding.fingerprint)))

    def recheck(self):
        """Everything that can be found out for free: permit, clock, barrier, RPC chain, contract code."""
        need(not self._closed, "closed stand")
        self._review()
        need(self.clock_trusted(), "unsynchronized clock")
        self.barrier.check()
        require(quantity(self.rpc.call("eth_chainId")) == CHAIN_ID, "STATE_UNAVAILABLE")
        store = self._store("recheck")
        probe, end = LightAdapter(self.binding, store).el, self.monotonic() + WINDOW_SECONDS
        while True:
            status, = probe.batch([("eth_syncing", [])], CALL_SECONDS)
            if status is False:
                break
            require(type(status) is dict and bool(status) and self.monotonic() < end, "STATE_UNAVAILABLE")
            self._pause(PROBE_SECONDS)
        return recheck_deployment(self.binding, store, clock_trusted=self.clock_trusted(), now=self.wall)

    # Registry calls

    def _nonce(self, payer):
        """Taken from the chain. Any other use of the wallet since our last call ends the run."""
        latest, pending = (quantity(self.rpc.call("eth_getTransactionCount", payer, tag))
                           for tag in ("latest", "pending"))
        expected = self._nonces.get(payer)
        if expected is None:
            need(latest == pending, "wallet has a pending transaction")
            return latest
        # Our previous receipt was already checked, so a smaller number is only a lagging RPC.
        need(max(latest, pending) <= expected, "wallet was used elsewhere")
        return expected

    def sign(self, call):
        need(not self._closed and self._ready is None and not self._open_call, "previous call is not settled")
        nonce = self._nonce(call["from"])
        signed = self.signer(dict(
            {k: call[k] for k in ("type", "chainId", "from", "to", "value", "data", "stage")}, nonce=nonce,
            gasLimit=str(self.reviewed["max_gas_per_call"]), maxFeePerGas=str(self.reviewed["max_fee_per_gas_wei"]),
            maxPriorityFeePerGas=str(self.plan.priority_fee_wei)))
        need(type(signed) is bytes, "signed bytes")
        self._ready = signed, call["from"], nonce
        return signed, nonce

    def send(self, signed):
        """The permission to send is given up before the request leaves. A lost answer cannot restore it."""
        ready, self._ready = self._ready, None
        need(not self._closed and ready is not None and signed == ready[0] and self.sends < 24, "unexpected submission")
        self.sends += 1
        self._nonces[ready[1]] = ready[2] + 1
        self._open_call, self._transaction, self._asked = True, None, None
        transaction = hexdata(self.rpc.call("eth_sendRawTransaction", "0x" + signed.hex()))
        need(len(transaction) == 32, "transaction hash")
        self._transaction = transaction
        return transaction

    def receipt(self, transaction):
        """The coordinator asks four times a second, the RPC hears it once in three seconds."""
        need(self._open_call and transaction == self._transaction, "unexpected receipt request")
        if self._asked is not None and self.monotonic() - self._asked < RECEIPT_SECONDS:
            return None
        self._asked = self.monotonic()
        found = self.rpc.call("eth_getTransactionReceipt", "0x" + transaction.hex())
        if found is None:
            return None
        self._open_call = False
        return encode(found)

    # State for the coordinator, the probes and the node processes

    def publish(self, run):
        need(not self._closed and self.cases is None, "second publication")
        clocks = dict(wall=self.wall, monotonic=self.monotonic)
        source = SnapshotPort(LightAdapter(self.binding, self._store("state")), run.selection, registry_run=run,
                              **clocks)
        writer, markers = self._stack.enter_context(publication_fds())
        pipes = {}
        for role in "ARB":
            pipes[role] = os.pipe()
            for fd in pipes[role]:
                self._stack.callback(os.close, fd)
        publisher = Publisher(source, [end for _, end in pipes.values()], publication=writer)
        ports, spools, journals = {}, {}, {}
        for role, marker, nft in zip("ARB", markers, run.selection.nfts, strict=True):
            path = self.private / (role + ".spool")
            out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
            self._stack.callback(os.close, out)
            spools[role] = os.open(path, os.O_RDONLY)
            self._stack.callback(os.close, spools[role])
            ports[role] = TapPort(pipes[role][0], publisher.public, self.binding, run.selection, publication=marker,
                                  not_after=run.not_after, spool=out, **clocks)
            journals[role] = self._stack.enter_context(closing(
                BoundJournal(str(self.private / ("probe-" + role + ".sqlite")), self.binding.profile, nft)))
        self.ports, self.selection = ports, run.selection
        self.probes = ProbeNodes(ports, run.selection, self.secrets, journals, clock=self._now)
        self._open(run, publisher, spools)
        return publisher, ports, LightAdapter(self.binding, self._store("finality"))

    def _open(self, run, publisher, spools):
        """Captures listen from here on, so that no case can start before them."""
        keys = {}
        for role, nft in zip("ARB", run.selection.nfts, strict=True):
            keys[role] = self.private / (role + "-key.json")
            private_json(keys[role], dict(nft=nft, **self.secrets[role]))
        state = dict(nfts=run.selection.nfts, profile=self.binding.profile.hex(),
                     fingerprint=self.binding.fingerprint.hex(), public=publisher.public.hex(),
                     not_after=run.not_after, addresses=[a.hex() for a in self.binding.addresses],
                     **{k: [rule.hex() for rule in getattr(run.selection, k)] for k in ("edges", "connections")})
        folder = self.directory / "nodes"
        folder.mkdir()
        os.chmod(folder, 0o711)
        self.cases = self._open_cases(
            folder, run_id=self.reviewed["run_id"], state=state, spools=spools, keys=keys,
            publications={role: port.publication for role, port in self.ports.items()}, monotonic=self.monotonic)
        self._stack.callback(self.cases.close)
        self.cases.open()

    # Base cases

    def start_case(self, case):
        self.playing = case
        self.cases.start(case)

    def case_finished(self):
        return self.cases.finished()

    def stop_case(self):
        self.playing = None
        return self.cases.stop()

    # Changes

    def probe(self, stage, state):
        return self.probes.frame(stage, state)

    def relay(self):
        return self.probes.relay

    def emitted(self):
        """What R's core sent in this process, plus every frame on both links: no node runs now, so none may appear."""
        self._captured += self.cases.quiet_frames()
        return self.probes.relayed + self._captured

    # N08

    def rules(self):
        return self.barrier.rules()

    def raise_barrier(self):
        need(not self._closed, "closed stand")
        self._before = self.emitted(), self.probes.messages
        self.barrier.up()

    def counters(self):
        frames, messages = self._before
        return dict(blocked_packets=self.barrier.dropped(), emitted_frames=self.emitted() - frames,
                    replacement_ids=self.probes.messages - messages)

    def lower_barrier(self):
        self.barrier.down()

    def reachable(self):
        return self.barrier.reachable()
