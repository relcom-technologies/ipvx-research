"""NET-001-L preparation. Only the local, pinned light client may supply state.

No endpoint discovery, network entry point, signer or launch decision here.
The caller supplies the approved bootstrap and owns the adapter store lifecycle.
"""
from hashlib import sha256
import json
from pathlib import Path
import time

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import CHAIN_ID, hexdata
from freshness import ClockFence, SECOND
from bcp.state import StateView
from bcp.wire import Reject, require
from lightclient.bcp02.light import HELIOS_VERSION, LightAdapter, LightBinding, LoopbackEndpoint

HERE = Path(__file__).resolve().parent
REG = HERE.parent / "bcp02-reg-001-lc"
REG_DIGEST = "25e2a2a7a6af4d9111aa37fd111433ab32c5b23bdc7cd11008dc02b3f1f2a5b1"
NAMES = ("NodeRegistry", "TransitPolicy", "ConnectionPolicy")
PROBE_SECONDS = 5
READY_SECONDS = 300


def run6_binding(*, checkpoint, bootstrap, binary_sha256):
    """Pin the approved deployment. The November beacon root is never a default."""
    raw = (REG / "protocol.json").read_bytes()
    require(sha256(raw).hexdigest() == REG_DIGEST, "STATE_UNAVAILABLE")
    baseline = json.loads(raw)
    result = (REG / "result.json").read_bytes()
    require(sha256(result).hexdigest() == baseline["results"]["sha256"], "STATE_UNAVAILABLE")
    previous = json.loads(result)
    plan = json.loads((HERE / "protocol.json").read_bytes())
    deployment = plan["contracts"]
    pins = baseline["contracts"]
    helios = baseline["helios"]
    require(deployment["choice"] == "reuse_reg001_run6_after_runtime_recheck"
            and deployment["require_finalized_code_check_before_writes"] is True
            and deployment["mainnet_forbidden"] is True
            and deployment["chain_id"] == pins["chain_id"] == CHAIN_ID == 11155111
            and tuple(pins["names"]) == NAMES
            and [deployment["reg001_run6"][name] for name in NAMES] == pins["addresses"]
            and plan["state_source"]["read_mode"] == "LC"
            and plan["state_source"]["read_mode_Q_allowed"] is False
            and binary_sha256 == bytes.fromhex(previous["helios_binary_sha256"])
            and checkpoint != hexdata(previous["checkpoint"]), "STATE_UNAVAILABLE")
    binding = LightBinding(
        LoopbackEndpoint(helios["endpoint"]),
        tuple(map(hexdata, pins["addresses"])), tuple(map(hexdata, pins["runtime_keccak256"])),
        checkpoint, bootstrap, binary_sha256, HELIOS_VERSION,
        helios["execution_rpc"], helios["consensus_rpc"],
    )
    require(binding.profile == hexdata(previous["profile"]), "PROFILE_MISMATCH")
    return binding


def recheck_deployment(binding, store, *, clock_trusted, now=time.time, diagnostic=None):
    """Validate all three runtimes and immutable links at one finalized hash.

    Empty selection still invokes Adapter._snapshot's code and getter checks.
    Refuse to reuse a historical result, a different binding or a stale read.
    This returns evidence for permit review. It cannot grant an authorization.
    """
    expected = run6_binding(checkpoint=binding.checkpoint_cl_root,
                            bootstrap=binding.bootstrap_execution,
                            binary_sha256=binding.client_binary_sha256)
    require(expected == binding, "STATE_UNAVAILABLE")
    adapter = LightAdapter(binding, store)
    if diagnostic is None:
        bundle = adapter.read(Selection(), now=int(now()), clock_trusted=clock_trusted)
    else:
        from diagnostics import checked
        bundle = checked(adapter, Selection(), diagnostic, now=int(now()), clock_trusted=clock_trusted)
    cp = bundle.view.latest.checkpoint
    bundle.view.check(binding.profile, cp, int(now()))
    return cp


class WindowReader:
    """Single state-reader loop. Probe on a monotonic timer, age by header UTC.

    A normal syncing response is not a failed required read. A failed RPC or
    full read invalidates cached use immediately. Never mask a rejection by
    retrying the same read. A caller must terminate that case on failure.
    """

    def __init__(self, adapter, selection, *, wall=time.time, monotonic=time.monotonic):
        self.adapter = adapter
        self.selection = selection
        self.wall = wall
        self.monotonic = monotonic
        self._fence = ClockFence()
        self._last_probe_ns = self._last_read_ns = None
        self._ready = False
        self._view = None
        self._failure = None

    def _time(self, clock_trusted):
        return self._fence.sample(self.monotonic(), self.wall(), clock_trusted=clock_trusted)

    def _check_failure(self):
        if self._failure == "STATE_UNAVAILABLE" and self._view is not None:
            # N08 reports stale L once its age limit passes, even after the
            # mandatory read failed and the cache stopped serving packets.
            last = self._view.latest
            self._fence.until_ns(StateView(last, last, self._view.attestation))
        if self._failure:
            raise Reject(self._failure)

    def current(self, *, clock_trusted):
        """For the current selection only. Both packet C and latest L must be fresh."""
        return self.current_window(clock_trusted=clock_trusted)[0]

    def current_window(self, *, clock_trusted):
        """Return the verified view and its exclusive monotonic age limit."""
        _, utc = self._time(clock_trusted)
        self._check_failure()
        require(self._view is not None, "STATE_UNAVAILABLE")
        self._view.check(self.adapter.binding.profile, self._view.packet.checkpoint, utc)
        return self._view, self._fence.until_ns(self._view)

    def poll(self, *, clock_trusted, packet_checkpoint=None, confirmed_core_checkpoint=None):
        """Return a new verified view or None when no full read is due.

        A requested packet checkpoint or saved core point forces a full read.
        A probe cannot attest ancestry or return a view for a different packet.
        """
        start, utc = self._time(clock_trusted)
        self._check_failure()
        required = packet_checkpoint is not None or confirmed_core_checkpoint is not None
        if (not required and self._last_probe_ns is not None
                and start - self._last_probe_ns < PROBE_SECONDS * SECOND):
            return None
        self._last_probe_ns = start
        try:
            syncing, = self.adapter.el.batch([("eth_syncing", [])], 3.0)
            if syncing is not False:
                require(type(syncing) is dict and bool(syncing) and not required, "STATE_UNAVAILABLE")
                self._ready = False
                return None
            if self._ready and not required and start - self._last_read_ns < READY_SECONDS * SECOND:
                return None
            bundle = self.adapter.read(self.selection, now=utc, clock_trusted=clock_trusted,
                                       packet_checkpoint=packet_checkpoint,
                                       confirmed_core_checkpoint=confirmed_core_checkpoint)
            _, ended = self._time(clock_trusted)
            view = bundle.view
            view.check(self.adapter.binding.profile, packet_checkpoint or view.latest.checkpoint, ended)
            self._fence.until_ns(view)
            self._view = view
            self._last_read_ns = start
            self._ready = True
            return view
        except Reject as error:
            self._failure = error.code
        except (OSError, ValueError, TypeError):
            self._failure = "STATE_UNAVAILABLE"
        if self._failure == "STATE_UNAVAILABLE":
            self._time(clock_trusted)
        self._check_failure()
