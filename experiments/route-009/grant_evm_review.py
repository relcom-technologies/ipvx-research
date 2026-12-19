"""Replay signed Ethernet records against pinned MemoryEVM reads.

The schedule supplies each local update. The frames cannot establish which
policy ran, why a sender stayed silent or what the endpoints decrypted.
This reader runs neither the contracts nor any participant.
"""
from collections import Counter
from contextlib import ExitStack
from itertools import product
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_contracts import BACKUP, CASES, FIXTURE, PRIMARY, PROFILE, check, digest, views
from profile8 import canonical
from capture_reader import bounded, document
from transit_review import _Replay, build, elapsed, fresh, message, payload

EFFECTIVE = "f55b4ae63be83302959742e9cb534a2c2251fa6433af0dbc22881c2bb0204bf9"
OBSERVED = "75a1bf5e65263ab8f6b25d437cdedcd7f8bbc32f4e7354cc396ec4367f14846e"
OFFER, REFRESH = 6_500_001, 6_750_000


class _Contracts(_Replay):
    def __init__(self, base, rows, stack, links, rights):
        super().__init__(base, rows, stack, nodes=PRIMARY+BACKUP[1:-1])
        self.transit, self.rights = links, rights

    def edges(self, nodes):
        return tuple((self.transit[a, b], 1) for a, b in zip(nodes, nodes[1:]))

    def announce(self, nodes, us):
        issued = elapsed(us)["now"]
        previous = None
        for i, (a, b) in enumerate(zip(nodes, nodes[1:])):
            f = self.send(us, a, b, 4).frame.fields
            suffix = nodes[i::-1]
            check(f["path"] == suffix and f["edges"] == self.edges(suffix)
                  and (f["issued"], f["expires"]) == (issued, issued+30), "contract announcement")
            if previous is None:
                fresh(self.seen, f["nonce"])
            else:
                check(f["nonce"] == previous["nonce"] and
                      all(f[k][1:] == previous[k] for k in ("nodes", "edges", "node_signatures")),
                      "changed signed suffix")
            previous = f

    def packet(self, origin, nodes, kind):
        msg, body = message(origin, 11), payload(origin, 11)
        request = digest(body)
        plain = body if kind == 5 else build.receipt_plaintext(origin, msg, request, 2, request)
        issued = elapsed(REFRESH)["now"]
        for i, (a, b) in enumerate(zip(nodes, nodes[1:])):
            f = self.send(REFRESH, a, b, kind).frame.fields
            check((f["sender"], f["next"], f["hop_index"]) == (a, b, i), "packet hop")
            if i == 0:
                check(f["path"] == nodes and f["edges"] == self.edges(nodes)
                      and (f["rule"], f["version"]) == (self.rights[nodes[0], nodes[-1]], 1)
                      and (f["message"], f["request_hash"]) == (msg, request)
                      and (f["issued"], f["expires"]) == (issued, issued+60)
                      and len(f["ciphertext"]) == len(plain)+16, "contract packet binding")
                fresh(self.seen, f["packet"])
                fresh(self.seen, f["enc"])
                immutable = f["immutable"]
            # Includes the ciphertext and source signature. PublicCore checks both hashes.
            check(f["immutable"] == immutable, "changed immutable packet")

    def replay(self, origin, latest, sent):
        for nodes, us in ((PRIMARY, 100_000), (BACKUP, 1_250_000)):
            for a, b in zip(nodes, nodes[1:]):
                self.finish(self.begin(us, a, b))
        for nodes in (PRIMARY, PRIMARY[::-1], BACKUP, BACKUP[::-1]):
            self.announce(nodes, 1_500_000)
        check(not self.cores[origin].routes(**elapsed(OFFER)), "route at offer")
        for nodes in (PRIMARY, PRIMARY[::-1]):
            self.announce(nodes, REFRESH)
        # Both signed renewals use the original view. Install L everywhere before DATA.
        for core in self.cores.values():
            latest.check(PROFILE, core.state.packet.checkpoint, elapsed(REFRESH)["now"])
            core.journal.checkpoint(latest.latest.checkpoint, latest.attestation.latest_extends_saved)
            core.state = latest
        if sent:
            nodes = PRIMARY if origin == 1 else PRIMARY[::-1]
            self.packet(origin, nodes, 5)
            self.packet(origin, nodes[::-1], 6)
        check(len(self.sessions) == len(self.cores) == 14 and not self.queued and not self.waiting
              and len(self.trace) == self.received == len(self.rows), "incomplete contract replay")


def review(folder: Path):
    check(folder.is_dir() and not folder.is_symlink(), "recording directory")
    trials = {f"{case}-{src}-{policy}": (case, src, policy)
              for case, src, policy in product(CASES, (1, 2), ("original", "paired"))}
    missing = {k+".json" for k in trials} | {"registration.json", "effective.json", "observed.json"}
    for item in folder.iterdir():
        check(item.name in missing, "unexpected file")
        missing.remove(item.name)
    check(not missing, "incomplete recording directory")
    pairs = [[n.signing_key.hex(), n.encryption_key.hex()] for n in FIXTURE.values()]
    check(bounded(folder/"registration.json", 8192) == canonical(pairs)+b"\n", "registration")
    effective = bounded(folder/"effective.json", 128 << 10)
    observed = bounded(folder/"observed.json", 8192)
    check(digest(effective).hex() == EFFECTIVE and digest(observed).hex() == OBSERVED, "fixture hashes")
    records = document(effective)
    states, links, rights = views(records)
    histories, hashes, observations = {}, {}, []
    kinds, starts, seen = Counter(), Counter(), set()
    octets = sessions = 0
    for label, (case, src, policy) in trials.items():
        sent = case == "same" or policy == "paired" and case in ("advance", "enroll", "unused")
        outcome = "confirmed" if sent else "KEY_REVOKED" if case == "owner" else "POLICY_DENIED"
        raw = bounded(folder/(label+".json"), 320 << 10)
        rows = json.loads(raw.decode("ascii"))
        check(type(rows) is list and len(rows) == 84+14*sent and raw == canonical(rows)+b"\n",
              "frame recording "+label)
        with ExitStack() as stack:
            reader = _Contracts(states["same"], rows, stack, links, rights)
            reader.replay(src, states[case], sent)
            check(seen.isdisjoint(reader.seen), "repeated identifier across trials")
            seen.update(reader.seen)
            sessions += len(reader.sessions)
            histories[label] = reader.trace
        schedule = [row[:6] for row in histories[label]]
        observations.append([label, outcome, len(schedule), digest(canonical(schedule)).hex()])
        hashes[label] = digest(raw).hex()
        starts[policy] += sent
        kinds.update(row[4] for row in schedule)
        octets += sum(row[5] for row in schedule)
    frames, exchanges = sum(kinds.values()), sum(starts.values())
    check(starts == {"original": 2, "paired": 8} and
          kinds == {1: 448, 2: 448, 3: 448, 4: 1344, 5: 70, 6: 70}, "series totals")
    expected = dict(trials=len(trials), frames=frames, confirmed=exchanges, discarded=len(trials)-exchanges,
                    effective=digest(canonical(records)).hex(), observations=observations)
    check(observed == canonical(expected)+b"\n", "observation schedule")
    manifest = "".join(f"{hashes[k]}  {k}.json\n" for k in sorted(hashes))
    return dict(trials=len(trials), frames=frames, octets=octets, sessions=sessions,
                hello=kinds[1], challenge=kinds[2], confirm=kinds[3], route=kinds[4],
                data=kinds[5], receipt=kinds[6], exchanges=exchanges, original=starts["original"],
                paired=starts["paired"], silent=len(trials)-exchanges,
                public=digest(canonical(histories)).hex(), manifest=digest(manifest.encode("ascii")).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: grant_evm_review.py DIRECTORY")
    print(canonical(review(Path(sys.argv[1]))).decode("ascii"))
