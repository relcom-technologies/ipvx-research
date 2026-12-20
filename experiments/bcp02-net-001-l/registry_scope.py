"""Bind NET-001-L snapshots to the approved plan and checked setup events.

This is a local consistency check, not an inclusion or finality proof. The
coordinator owns the signed review, checked receipts, journal and deadlines.
No query, signing service or transaction is available here.
"""
from dataclasses import replace
from hashlib import sha256
import re

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import CHAIN_ID, hexdata, keccak256
from audit import STAGES, registry_plan
from bcp.state import Connection, Edge, Node, Snapshot
from bcp.wire import Checkpoint, require, uint
from reader import run6_binding
from review import encode, need, review


PARTIES = ("A", "R", "B")
EDGES = ("AR", "RA", "RB", "BR")
PATHS = {"AB": ("AR", "RB"), "BA": ("BR", "RA")}
CONFLICT = "STATE_CONFLICT"


def _rule(run, name, nodes, addresses):
    # The six static ABI words used by ruleIdFor in the two policy contracts.
    domain, address = (("transit", addresses[1]) if name in EDGES
                       else ("connection", addresses[2]))
    salt = sha256(f"IPvX/NET-001-L/{run}/{name}".encode("ascii")).digest()
    prefix = keccak256(f"IPvX-BCP/0.2/{domain}-rule".encode("ascii"))
    return keccak256(prefix + uint(CHAIN_ID, 32) + address.rjust(32, b"\0")
                     + uint(nodes[name[0]], 32) + uint(nodes[name[1]], 32) + salt)


def _selection(plan, binding, setup):
    need(type(setup) is dict and set(setup) == {"nodes", "rules"}, "setup fields")
    ids = setup["nodes"]
    need(type(ids) is dict and set(ids) == set(PARTIES), "setup parties")
    nodes = {}
    for name in PARTIES:
        value = ids[name]
        need(type(value) is str and re.fullmatch("[1-9][0-9]{0,77}", value)
             and int(value) < 2**256, "canonical NFT number")
        nodes[name] = int(value)
    need(nodes["A"] < nodes["R"] < nodes["B"], "registration order")
    rules = {name: _rule(plan["run_id"], name, nodes, binding.addresses)
             for name in (*EDGES, *PATHS)}
    need(setup["rules"] == {k: "0x"+v.hex() for k, v in rules.items()}, "setup rules")
    selection = Selection(tuple(nodes.values()), tuple(rules[e] for e in EDGES),
                          tuple(rules[c] for c in PATHS))
    return nodes, rules, selection


def _expected(plan, binding, ids, rules, stage):
    rotated = stage == "N06"
    nodes = {}
    for name, nft in ids.items():
        owner = plan["wallets"]["W2" if name == "B" else "W1"]
        changed = rotated and name == "A"
        signing, encryption = plan["public_keys"]["rotatedA" if changed else name]
        nodes[nft] = Node(nft, hexdata(owner), 2 if changed else 1,
                          hexdata(signing), hexdata(encryption), 1, 2 if name == "R" else 1)
    edges = {}
    for name in EDGES:
        withdrawn = name == "RB" and stage in ("N07a", "N06")
        inactive = withdrawn or (rotated and "A" in name)
        rule = rules[name]
        edges[rule] = Edge(rule, ids[name[0]], ids[name[1]], 2 if withdrawn else 1,
                           1, 1, 1, 1500, 7, 2 if inactive else 1)
    connections = {}
    for name, path in PATHS.items():
        withdrawn = name == "BA" and stage != "setup"
        inactive = withdrawn or rotated
        rule = rules[name]
        allowed = frozenset(rules[e] for e in path if not inactive and edges[rules[e]].status == 1)
        connections[rule] = Connection(rule, ids[name[0]], ids[name[1]], 2 if withdrawn else 1,
                                       1, 1, 7, 2, 1500, 2 if inactive else 1, allowed)
    return Snapshot(binding.profile, binding.bootstrap_execution, nodes, edges, connections)


class RegistryRun:
    """Single-writer schedule. Attach once to a new three-reader publisher.

    A trusted caller supplies the last checked setup receipt, then each checked
    mutation receipt. A later finalized point requires separate ancestry evidence
    from that caller. A state match alone cannot demonstrate inclusion.
    """

    def __init__(self, *, envelope, reviewed, public_key, now, binding, wallets, keys,
                 setup, block_number, block_hash, anchor=None):
        review(envelope, reviewed=reviewed, public_key=public_key, now=now)
        plan = registry_plan(reviewed["run_id"], wallets, keys)
        need(sha256(encode(plan)).hexdigest() == reviewed["registry_plan_sha256"], "registry plan")
        need(binding.fingerprint.hex() == reviewed["light_binding_sha256"], "light binding")
        require(run6_binding(checkpoint=binding.checkpoint_cl_root,
                             bootstrap=binding.bootstrap_execution,
                             binary_sha256=binding.client_binary_sha256) == binding, CONFLICT)
        ids, rules, self.selection = _selection(plan, binding, setup)
        self.binding = binding
        self._states = tuple(_expected(plan, binding, ids, rules, stage) for stage in STAGES)
        self._index = -1
        self._point = binding.bootstrap_execution
        self._pending = None
        self._attached = False
        self.expect("setup", block_number, block_hash, anchor=anchor)

    @property
    def stage(self):
        return STAGES[self._index] if self._index >= 0 else None

    def attach(self, binding, selection):
        require(not self._attached and self.binding == binding and self.selection == selection, CONFLICT)
        self._attached = True

    def expect(self, stage, block_number, block_hash, *, anchor=None):
        """Arm one checked receipt. Its verified anchor can arrive later, once."""
        target = self._index + 1
        need(target < len(STAGES) and stage == STAGES[target], "unexpected stage")
        need(type(block_number) is int and self._point.number < block_number < 2**64
             and type(block_hash) is bytes and len(block_hash) == 32 and any(block_hash)
             and block_hash != self._point.block_hash, "inclusion block")
        # A busy period may separate the receipt from its first finalized
        # descendant. Never replace the pending receipt or an existing pin.
        if self._pending is not None:
            need(anchor is not None and self._pending == (block_number, block_hash, None),
                 "pending receipt")
        # If finality has advanced beyond the inclusion block, use the
        # exact descendant already verified by the external inclusion audit.
        if anchor is not None:
            need(type(anchor) is Checkpoint and anchor.number >= block_number
                 and anchor.timestamp > self._point.timestamp and any(anchor.state_root)
                 and any(anchor.block_hash)
                 and (anchor.number == block_number) == (anchor.block_hash == block_hash),
                 "inclusion anchor")
            anchor.encode()
        self._pending = block_number, block_hash, anchor

    def check(self, snapshot):
        """Check the prospective publication. Do not advance on partial delivery."""
        require(self._attached, "STATE_UNAVAILABLE")
        cp = snapshot.checkpoint
        previous = self._point
        require(cp == previous or (cp.number > previous.number and cp.timestamp > previous.timestamp
                                   and cp.block_hash != previous.block_hash), CONFLICT)
        index = self._index
        if self._pending is not None:
            number, block_hash, anchor = self._pending
            if cp.number < number and index < 0:
                # The last setup consent is still waiting for finality.
                # No previous approved state exists to publish.
                return None
            if cp.number >= number:
                if anchor is None:
                    require(cp.number == number and cp.block_hash == block_hash, CONFLICT)
                else:
                    require(cp == anchor, CONFLICT)
                index += 1
        require(index >= 0 and snapshot == replace(self._states[index], checkpoint=cp), CONFLICT)
        return index

    def _published(self, index, checkpoint):
        if index != self._index:
            self._pending = None
            self._index = index
        self._point = checkpoint
