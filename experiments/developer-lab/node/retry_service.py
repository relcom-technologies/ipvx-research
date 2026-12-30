"""A retry decision is local to the sender. The harness never picks a path."""
from ipc_api import sha, check
from local_service import LABEL, POINT, rule, edges, Reject, reply
from profile_node import Persistent
from retry_policy import rank, skipped, opportunity, SPAN
from select_path import admitted
from storage import elapsed
from transfer import message_id


def describe(p):
    return [p.cost,p.hops,list(p.nodes),[[k.hex(),v] for k,v in p.edges],sha(p.session)]


class Retrying(Persistent):
    max_cost = None

    def connect(self):
        super().connect()
        self.startup_end = elapsed(self.epoch)+1800
        self.converged = False

    def choices(self, size):
        n = self.node
        target = 3-n.nft
        key = rule(n.nft,target)
        live = {k:(sid,) for k,sid in n.sids.items() if LABEL[k] in self.available}

        def read(bundle,now,mono):
            grant = bundle.view.latest.connections.get(key)
            if grant is None or grant.status != 1:
                raise Reject("POLICY_DENIED")
            paths = admitted(n.core._core,destination=target,connection=(key,1),up=live,
                             traffic=0,size=size,now=now,monotonic=mono,clock_trusted=True)
            return sorted(set(p for p in paths if self.max_cost is None or p.cost <= self.max_cost))

        return n.core._invoke(POINT,read,**n.instant)

    def visible(self):
        if self.node.role in "RS":
            return {}
        try:
            candidates = self.choices(224)
        except Reject as err:
            if err.code not in ("POLICY_DENIED","KEY_REVOKED","STATE_STALE","STATE_UNAVAILABLE"):
                raise
            return {}
        view = {}
        for path in candidates:
            view.setdefault(LABEL[path.nodes[1]],path.cost)
        if len(view) == 2:
            self.converged = True
        return view

    def position(self, status=None):
        if status is None and self.tx.state.get("reason") == "POLICY_DENIED":
            return reply("POLICY_DENIED",self.tx.base,self.tx.length)
        return super().position(status)

    def receipt(self, decision):
        p = self.tx
        if p and p.pending and p.state["until"] and elapsed(self.epoch) >= p.state["until"]:
            p.stop("TIMEOUT",elapsed(self.epoch))
        if p is None:
            return super().receipt(decision)
        p.in_receipt = True
        try:
            super().receipt(decision)
        finally:
            p.in_receipt = False

    def attempt(self, raw):
        p = self.tx
        now = elapsed(self.epoch)
        s = p.state
        if s["cancelled"] or s["stopped"]:
            return self.position()
        if p.pending and (p.completion() or p.state["stopped"]):
            return self.position()
        mode = opportunity(now,s["due"],s["until"],s["attempts"])
        if mode == "STOP" or (s["admit_by"] and now >= s["admit_by"]):
            p.stop("TIMEOUT",now)
            return self.position()
        if mode == "WAIT" or (not self.converged and now < self.startup_end):
            return self.position()

        try:
            denied = self.authority()
            if denied:
                raise Reject(denied)
            paths = self.choices(len(raw)+16)
        except Reject as err:
            if err.code in ("POLICY_DENIED","KEY_REVOKED"):
                p.stop("POLICY_DENIED",elapsed(self.epoch))
                return self.position()
            if err.code not in ("STATE_STALE","STATE_UNAVAILABLE","NO_AUTHORIZED_ROUTE"):
                raise
            paths = []
        previous = s["last_router"]
        best = rank(paths,previous)
        now = elapsed(self.epoch)
        end = s["until"] or s["admit_by"]
        if end and now >= end:
            p.stop("TIMEOUT",now)
            return self.position()
        if best is None:
            self.tally["no_route"] += 1
            if p.pending:
                p.update(due=skipped(now,s["until"]))
                self.tally["skipped"] += 1
            elif not s["admit_by"]:
                p.update(admit_by=now+SPAN)
            return reply("NO_AUTHORIZED_ROUTE",p.base,p.length)

        n = self.node
        via = best.nodes[1]
        check(best.nodes == (1,via,2) and best.edges == edges(best.nodes)
              and best.session == n.sids[via], "unsupported fixture path")
        p.charge(raw,now,via)
        before = len(n.observed)
        n.emit(2,via,raw,message_id(raw))
        sent, = n.observed[before:]
        check(sent["kind"] == 5 and sent["direction"] == "tx","expected DATA")
        stamp = elapsed(self.epoch)
        sent.update(sent_ms=stamp,eligible=[describe(x) for x in paths],
                    prior=previous,attempt=p.state["attempts"],offset=p.base,
                    grant_version=1,previous_due=s["due"],deadline=s["until"])
        self.flush(self.link_log)
        p.sent(stamp)
        return self.position()
