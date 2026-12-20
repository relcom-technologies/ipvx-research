"""Offline replay of BOOTSTRAP-011 Ethernet frames with public inputs.

The caller supplies authenticated registry snapshots and verifies the event
schedule, guard outcomes and updates. Wire evidence shows which packets were
constructed. It cannot prove the admission time, absence of physical output
or delivery of plaintext. Blocked frames are checked separately under H1.
"""
from collections import defaultdict
from contextlib import ExitStack, closing
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-009"))
from packet_audit9 import _frame, _identity, _setup
from bootstrap import BODY, DOMAIN, require
from link_record import UPDATE, unwrap
from network import EPOCH, mac, rule, view
from select_path import choose
from transfer import Sender, datagram, message_id
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet, digest
from ticks11 import sample


def _clock(ms):
    return sample(EPOCH, ms)


def _receive(core, raw, ms, expected):
    try:
        decision = core.receive(raw, **_clock(ms))
    except Reject as err:
        require(err.code == expected, "unexpected refusal: "+err.code)
        return
    require(decision.action == expected, "unexpected decision: "+decision.action)
    return decision.frame.fields


class Replay:
    def __init__(self, stack, row, initial):
        self.r = r = row["relay"]
        a, b = row["source"], 3-row["source"]
        self.initial = initial

        def setup():
            cores = {n: Core(initial.profile, n, mac(n), view(initial, initial),
                             stack.enter_context(closing(Journal()))) for n in (a, r, b)}
            _setup(cores, a, r, b, row["setup"])
            return cores

        # A separate reference relay receives every ingress, including those
        # withheld by the clock gate. It cannot advance the trial relay's state.
        self.reference = setup()
        self.relay = setup()[r]
        self.ids = set()
        self.tokens = set()
        self.nonces = {self.fields(_frame(encoded))["nonce"] for encoded in row["setup"][6:]}
        # The setup contains one route advertisement in each link direction.
        self.seq = defaultdict(lambda: 1)

    def fields(self, raw):
        return decode_ethernet(raw, self.initial.profile)[2].fields

    def sequence(self, src, dst, fields):
        self.seq[src, dst] += 1
        require(fields["sequence"] == self.seq[src, dst], "sequence gap or repeat")

    def refresh(self, event):
        ms, src = event["ms"], event["src"]
        r, dst = self.r, 3-src
        raw, out = _frame(event["ingress"]), _frame(event["output"])
        first = _receive(self.reference[r], raw, ms, "CACHE_ROUTE")
        _receive(self.relay, raw, ms, "CACHE_ROUTE")
        final = _receive(self.reference[src], out, ms, "CACHE_ROUTE")
        require(first["path"] == (dst,) and final["path"] == (r, dst)
                and final["edges"] == ((rule(r, dst), 1),)
                and first["node_signatures"] == final["node_signatures"][1:]
                and first["issued"] == final["issued"] == EPOCH+ms//1000
                and first["expires"] == final["expires"] == first["issued"]+30
                and any(first["nonce"]) and first["nonce"] == final["nonce"]
                and first["nonce"] not in self.nonces, "route extension")
        self.sequence(dst, r, first)
        self.sequence(r, src, final)
        self.nonces.add(first["nonce"])

    def data(self, encoded, src, ms, identity, stream, outcome, snapshot):
        """Authenticate every input and replay only admitted inputs on the live-view copy."""
        dst, r = 3-src, self.r
        raw = _frame(encoded)
        token = _identity(identity)
        require(token not in self.ids, "repeated application ID")
        self.ids.add(token)
        if stream:
            clear, = Sender(token, bytes(range(8))).poll(0)
        else:
            clear = datagram(token, b"probe")
        f = _receive(self.reference[r], raw, ms, "FORWARD")
        require(raw[20] == 5 and f["source"] == src and f["destination"] == dst
                and f["rule"] == rule(src, dst) and f["version"] == 1
                and f["path"] == (src, r, dst) and f["hop_index"] == 0 and f["max_hops"] == 2
                and f["issued"] == EPOCH+ms//1000 and f["expires"] == f["issued"]+60
                and f["message"] == message_id(clear) and f["request_hash"] == digest(clear)
                and len(f["ciphertext"]) == len(clear)+16, "DATA binding")
        chosen = choose(self.reference[src], destination=dst, connection=(f["rule"], 1), traffic=0,
                        size=len(clear)+16, up={r: {f["session"]}}, **_clock(ms))
        require((chosen.nodes, chosen.edges) == (f["path"], f["edges"]), "route choice")
        self.sequence(src, r, f)
        for value in (f["packet"], f["enc"]):
            require(any(value) and value not in self.tokens, "packet ID or encapsulation")
            self.tokens.add(value)
        self.relay.state = view(self.initial, snapshot)
        if outcome not in ("UNAVAILABLE", "EXPIRED"):
            expected = "POLICY_DENIED" if outcome == "POLICY_DENIED" else "FORWARD"
            _receive(self.relay, raw, ms, expected)
        return f

    def egress(self, encoded, incoming, ms):
        """A hypothetical public receive stops at the missing decryption key."""
        raw = _frame(encoded)
        dst = incoming["destination"]
        f = self.fields(raw)
        require(raw[20] == 5 and f["hop_index"] == 1
                and f["immutable"] == incoming["immutable"], "changed DATA")
        self.sequence(self.r, dst, f)
        _receive(self.reference[dst], raw, ms, "STATE_UNAVAILABLE")
        return raw


def audit(log, heads, heights, *, renewal_heights=None):
    """Report DATA egress only. Excludes route updates and the unsent candidate."""
    require(type(log) is dict and log.keys() == {
        "source", "relay", "initial", "initial_update", "setup", "queued_at", "stream_id",
        "ingress", "queued", "release_ms", "release", "retry_ticket", "probes", "renewals"
    }, "trial fields")
    a, r = log["source"], log["relay"]
    require(type(a) is int and a in (1, 2) and type(r) is int and r in (3, 4), "path")
    require(type(heads) is dict and 1 in heads, "initial view")
    initial = heads[1]
    # Full certificate verification uses the caller's local witness pins.
    # Tie the addressed H1 body to the initial snapshot used on this path.
    update = unwrap(r, _frame(log["initial_update"]))
    size = BODY.size+257
    require(len(update) == UPDATE.size+size+556
            and UPDATE.unpack_from(update) == (b"IXU2", r, 0, size)
            and update[UPDATE.size+BODY.size] == 15
            and digest(DOMAIN+update[UPDATE.size:UPDATE.size+BODY.size])
            == initial.checkpoint.block_hash, "initial envelope")
    require(log["initial"] == initial.checkpoint.block_hash.hex()
            and type(log["queued_at"]) is int and log["queued_at"] == EPOCH
            and type(log["release_ms"]) is int and log["release_ms"] == 3000
            and log["release"] == "STALE" and log["retry_ticket"] == "NO_TICKET", "old ticket")
    probes, renewals = log["probes"], log["renewals"]
    require(type(probes) is list and 0 < len(probes) <= 76
            and type(heights) is list and len(probes) == len(heights)
            and type(renewals) is list and len(renewals) <= 12, "event count")
    if renewal_heights is not None:
        require(len(renewal_heights) == len(renewals), "renewal state count")
    for event in renewals:
        require(type(event) is dict and event.keys() == {"ms", "src", "ingress", "output", "before"}
                and type(event["before"]) is int and type(event["ms"]) is int
                and type(event["src"]) is int and event["src"] in (1, 2), "renewal event")
    count = octets = skipped = j = 0
    last, seen, prior = 3000, 1, None
    with ExitStack() as stack:
        replay = Replay(stack, log, initial)
        held = replay.data(log["ingress"], a, 0, log["stream_id"], True, "QUEUED", initial)
        queued = replay.egress(log["queued"], held, last)
        for i, (probe, h) in enumerate(zip(probes, heights)):
            require(type(probe) is dict and probe.keys() == {
                "ms", "src", "id", "ingress", "output", "outcome"}, "probe fields")
            ms, src, outcome = probe["ms"], probe["src"], probe["outcome"]
            require(type(ms) is int and last <= ms <= 25500
                    and type(src) is int and src in (1, 2)
                    and outcome in ("SENT", "POLICY_DENIED", "UNAVAILABLE", "EXPIRED"), "probe")
            require(type(h) is int and seen <= h <= 8 and h in heads
                    and heads[h].checkpoint.number == h, "installed height")
            while j < len(renewals) and renewals[j]["before"] == i:
                event = renewals[j]
                require(last <= event["ms"] <= ms and event["ms"] != prior, "renewal order")
                if renewal_heights is not None:
                    replay.relay.state = view(initial, heads[renewal_heights[j]])
                replay.refresh(event)
                last = event["ms"]
                j += 1
            incoming = replay.data(probe["ingress"], src, ms, probe["id"], False, outcome, heads[h])
            if outcome == "SENT":
                octets += len(replay.egress(probe["output"], incoming, ms))
                count += 1
            else:
                require(probe["output"] is None, "output on refusal")
                skipped += int(outcome in ("UNAVAILABLE", "EXPIRED"))
            last, seen, prior = ms, h, ms
        require(j == len(renewals), "unconsumed renewal")
    return dict(queued_sha256=digest(queued).hex(), probes=len(probes), route_renewals=j,
                sink_frames=count, sink_octets=octets, blocked_before_admission=skipped,
                plaintext_verified=False)
