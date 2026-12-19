"""Check current-attempt admission against authenticated ROUTE-008 control traffic."""
from collections import Counter
from contextlib import closing
import json

from node9 import AttemptCore, Attempts
from profile8 import FAIL, HERE8, MODES, PEER_LINKS, PROFILE, REPORT_DOMAIN, best, check, elapsed, mac
from audit6 import capture, identity
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet


def replay(mode, *, attempts_factory=Attempts):
    source = HERE8 / "evidence" / mode
    hashes = {}
    scope = dict(schema="ROUTE-008", failures=FAIL)
    state, rows = identity(source, mode, hashes, set(), domain=REPORT_DOMAIN, **scope)
    _, wires, _, _, _, _ = capture(source, hashes, rows, mode, state, select=best, **scope)
    sessions = {}
    counts = Counter(loss=0)

    for n, row in rows.items():
        events = row["events"]
        with closing(Journal()) as journal:
            core = None
            for i, (at, op, *args) in enumerate(events):
                if op == "boot":
                    core = AttemptCore(PROFILE, n, mac(n), state, journal)
                    core.attempts = attempts_factory(PEER_LINKS[n])
                elif op == "halt":
                    core = None
                elif op in ("tx", "rx"):
                    peer, frame_hash = args
                    raw = wires[frame_hash]
                    if raw[20] not in (1, 2, 3):
                        continue
                    _, _, frame = decode_ethernet(raw, PROFILE)
                    clock = elapsed(at)
                    if op == "tx":
                        check(core is not None, "transmission outside local lifetime")
                        counts["sent"] += 1
                        if frame.kind == 1:
                            core.sent_hello(frame, clock["monotonic"])
                            core.attempts.start(peer, "challenge", frame.fields["nonce"])
                        elif frame.kind == 2:
                            core.sent_challenge(frame, clock["monotonic"])
                        else:
                            core.sent_confirm(frame, **clock)
                            counts["installs"] += 1
                        continue

                    following = events[i+1]
                    action = following[1] if following[2:4] == [peer, frame_hash] else None
                    if action in ("loss", "drop"):
                        check((action == "drop") == (core is None), "wrong worker lifetime")
                        counts["loss" if action == "loss" else "unavailable"] += 1
                        continue
                    check(core is not None, "input outside local lifetime")
                    try:
                        result = core.receive(raw, ingress_peer=peer, **clock)
                    except Reject as err:
                        check(action == "reject" and following[4] == err.code, "changed refusal")
                        counts["refused"] += 1
                    else:
                        check(action != "reject" and result.action == {
                            1: "PENDING_CHALLENGE", 2: "CONFIRM_SESSION", 3: "ADMIT_SESSION"
                        }[frame.kind], "changed handshake decision")
                        counts["received"] += 1
                        counts["installs"] += int(frame.kind == 3)
                elif op == "finish":
                    check(core is not None, "missing final generation")
                    local = {}
                    for sid, session in core._sessions.items():
                        peer = session.responder if n == session.initiator else session.initiator
                        check(peer not in local, "multiple sessions on a link")
                        local[peer] = sid
                    check(set(local) == set(PEER_LINKS[n]), "incomplete final sessions")
                    sessions.update({(n, p): s for p, s in local.items()})

    check(all(sessions[b, a] == s for (a, b), s in sessions.items()), "endpoints disagree")
    counts["links"] = len(sessions) // 2
    check(counts["sent"] == counts["received"] + counts["refused"] + counts["loss"] + counts["unavailable"],
          "unaccounted handshake input")
    return dict(counts)


if __name__ == "__main__":
    print(json.dumps({mode: replay(mode) for mode in MODES}, indent=2, sort_keys=True))
