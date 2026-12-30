"""NODE-003. One strict monotonic schedule for each outstanding IXT1 block."""
WAIT = 5000
SPAN = 3*WAIT
EXTRA = ("last_router","until","unsettled","reason","ended","admit_by")


def require(ok, text):
    if not ok:
        raise ValueError(text)


def rank(candidates, last):
    # The existing Path order is (cost, hops, nodes, versioned edges, session).
    # Penalize only the most recent unanswered router, regardless of session.
    return min(candidates, default=None, key=lambda p:(p.nodes[1] == last,p))


def opportunity(now, due, until, attempts):
    if not until:
        return "FIRST"
    if now >= until:
        return "STOP"
    if now < due or attempts >= 3:
        return "WAIT"
    return "RETRY"


def skipped(now, until):
    return until - ((until-now-1)//WAIT)*WAIT


class Schedule:
    """Extend the sender's existing authenticated cursor, including restart."""
    def __init__(self, tx, meta=None):
        super().__init__(tx,meta)
        if meta is None:
            saved = tx.load()
            require(all(k in saved for k in EXTRA),"missing schedule")
            self.state.update({k:saved[k] for k in EXTRA})
            s = self.state
            require(s["unsettled"] is False,"send outcome unknown")
            if self.pending and not (s["stopped"] or s["cancelled"]):
                require(type(s["last_router"]) is int and s["last_router"] > 0 and
                        type(s["until"]) is int and 0 < s["due"] <= s["until"] and
                        0 < s["attempts"] <= 3,"retry cursor")
            else:
                require(s["last_router"] is None and not s["until"],"retained hint")

    def update(self, **patch):
        if patch.get("stopped") or patch.get("cancelled") or patch.get("pending",1) is None:
            patch.update(last_router=None,until=0,unsettled=False,admit_by=0)
            patch.setdefault("reason",None)
            patch.setdefault("ended",None)
        super().update(**patch)

    def completion(self):
        # The BCP receipt journal alone contains no trusted arrival time.
        # An interrupted handoff cannot establish timely credit on recovery.
        if self.pending and not getattr(self,"in_receipt",False):
            from transfer import message_id
            row = self.tx.db.execute("SELECT phase FROM receipts WHERE source=? AND message=?",
                                     (self.tx.source,message_id(self.pending))).fetchone()
            if row == (2,):
                self.stop("UNPROVEN_RECEIPT",None)
            return False
        return super().completion()

    def charge(self,raw,now,first_hop):
        s = self.state
        require(not s["stopped"] and not s["cancelled"] and not s["unsettled"]
                and (self.pending is None or self.pending == raw)
                and opportunity(now,s["due"],s["until"],s["attempts"]) in ("FIRST","RETRY"),
                "closed opportunity")
        # A crash in this interval is ambiguous. Refuse to reissue on reopen.
        self.update(pending=raw.hex(),attempts=s["attempts"]+1,last_router=first_hop,
                    due=now+WAIT,unsettled=True,admit_by=0)

    def sent(self, now):
        require(self.state["unsettled"] is True,"unreserved DATA")
        end = self.state["until"] or now+SPAN
        self.update(until=end,due=min(end,now+WAIT),unsettled=False)

    def stop(self, reason, now):
        self.update(stopped=True,reason=reason,ended=now)
