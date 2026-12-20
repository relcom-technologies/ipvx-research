"""One-use, offline handoff of the reviewed registry calls. External signing and I/O."""
from copy import deepcopy
from dataclasses import dataclass, field
from hashlib import sha256
import json
import subprocess

from audit import ROOT, registry_plan
from decision import Decision, fresh, journal_operation
from review import encode, need, reserve_cost, unique


@dataclass(frozen=True)
class ReservedCall:
    """Only these exact bytes correspond to this durable reservation."""
    signed: bytes = field(repr=False)
    transaction: bytes
    tip: bytes


class RegistryWriter(Decision):
    def __init__(self, directory, envelope, *, reviewed, public_key, clock, binding, checked,
                 wallets, keys):
        self._plan = registry_plan(reviewed["run_id"], wallets, keys)
        need(sha256(encode(self._plan)).hexdigest() == reviewed["registry_plan_sha256"], "registry plan")
        self._clock = clock
        self._candidate = None
        self._dispatch_state = None
        self._results = []
        self._selection = None
        self._nonces = {}
        self._last_mined = None
        self._unverified_savings = 0
        super().__init__(directory, envelope, reviewed=reviewed, public_key=public_key,
                         now=clock(), binding=binding, checked=checked)

    def close(self):
        super().close()
        self._candidate = None

    @property
    def last_inclusion(self):
        """Provisional (height, hash, transaction index) from the last checked receipt."""
        return self._last_mined

    @property
    def setup_selection(self):
        return deepcopy(self._selection)

    @journal_operation
    def next_call(self):
        """Return the public fields for an external signer. No reservation is made."""
        need(self._candidate is None and self._gate is None, "outstanding evidence")
        return self._inspect(preview=True)

    def _inspect(self, **fields):
        data = encode(dict(plan=self._plan, deployment=self._terms["contracts"], results=self._results,
                           **fields))
        need(len(data) <= 524288, "registry input size")
        result = subprocess.run(["node", "--import", "./contracts/bcp02/test/offline.mjs",
                                 "experiments/bcp02-net-001-l/writer.mjs"],
                                input=data, cwd=ROOT, timeout=10,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        need(result.returncode == 0, "invalid signed registry call or receipt")
        return json.loads(result.stdout, object_pairs_hook=unique)

    @journal_operation
    def reserve(self, signed, *, nonce):
        """Check already signed bytes. Return the handoff only after the journal fsync."""
        need(self._candidate is None and self._gate is None, "outstanding evidence")
        need(type(signed) is bytes and 0 < len(signed) <= 131072, "signed transaction size")
        need(type(nonce) is int and 0 <= nonce <= 2**53-1, "expected nonce")
        call = self._inspect(signed="0x"+signed.hex(), nonce=nonce)
        payer = call["payer"]
        need(nonce > self._nonces.get(payer, -1), "reused payer nonce")
        gas, fee = int(call["gas"]), int(call["fee"])
        # Before the next verified stage, a provisional RPC receipt must not
        # release budget. Its reported charge may still differ from the proof.
        reserve_cost(self._reviewed, spent=self._spent+self._unverified_savings,
                     calls=self._calls, gas=gas, fee_per_gas=fee)
        transaction = bytes.fromhex(call["transaction"])
        tip = super().reserve(self._clock(), stage=call["stage"], transaction=transaction,
                              gas=gas, fee_per_gas=fee)
        handoff = ReservedCall(signed, transaction, tip)
        self._nonces[payer] = nonce
        self._candidate = (handoff, nonce, gas*fee)
        self._dispatch_state = None
        return handoff

    @journal_operation
    def dispatch(self, handoff, send_raw):
        """Pass the reserved bytes once to the operator's bounded, synchronous transport."""
        need(self._candidate is not None and self._candidate[0] is handoff
             and self._dispatch_state is None and self.tip == handoff.tip, "invalid dispatch")
        now = self._clock()
        need(type(now) is int and self._now <= now < self._terms["not_after"], "dispatch time")
        if self._pending[0] == "setup":
            need(now < self._terms["setup_deadline"], "setup deadline")
        if self._calls == 1:
            fresh(self._last_point, now)
        self._dispatch_state = "sending"
        acknowledged = send_raw(handoff.signed)
        need(self._candidate is not None and self._candidate[0] is handoff and
             type(acknowledged) is bytes and acknowledged == handoff.transaction,
             "unconfirmed dispatch")
        self._dispatch_state = "acknowledged"
        self._now = now
        return acknowledged

    @journal_operation
    def included(self, receipt):
        """Check a provisional JSON-RPC result. Unknown outcomes consume the slot."""
        need(self._candidate is not None, "no reservation")
        need(self._dispatch_state != "sending", "dispatch still pending")
        need(type(receipt) is bytes and 0 < len(receipt) <= 131072, "receipt size")
        doc = json.loads(receipt, object_pairs_hook=unique)
        handoff, nonce, worst = self._candidate
        call = self._inspect(signed="0x"+handoff.signed.hex(), nonce=nonce, receipt=doc)
        height, block, index = call["block"], bytes.fromhex(call["block_hash"][2:]), call["index"]
        need(height > self._last_point.number, "inclusion before checkpoint")
        if self._last_mined is not None:
            previous, old_hash, old_index = self._last_mined
            need(height > previous or (height == previous and block == old_hash and index > old_index),
                 "inclusion order")
        used, price = int(call["gas_used"]), int(call["gas_price"])
        tip = super().included(self._clock(), transaction=handoff.transaction,
                               receipt=bytes.fromhex(call["receipt"]), gas_used=used,
                               gas_price=price, status=1)
        self._unverified_savings += worst-used*price
        self._last_mined = height, block, index
        self._results.append(call["result"])
        if "setup" in call:
            self._selection = call["setup"]
        self._candidate = None
        return tip

    @journal_operation
    def observed(self, now, *, stage, point, evidence):
        """Called by the external stage verifier after inclusion proofs and case checks."""
        need(self._last_mined is not None, "missing inclusion")
        height, block, _ = self._last_mined
        need(point.number > height or (point.number == height and point.block_hash == block),
             "checkpoint before inclusion")
        tip = super().observed(now, stage=stage, point=point, evidence=evidence)
        self._unverified_savings = 0
        return tip
