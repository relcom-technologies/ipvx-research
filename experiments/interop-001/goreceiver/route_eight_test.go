//go:build stacklab

package main

import (
	"path/filepath"
	"testing"
)

// Use the signed RX and loss events to distinguish a frame captured on the
// link from a frame delivered to the protocol. A CONFIRM may be installed at
// the sender before the other end has received any evidence of that session.
type eightReplay struct {
	sevenReplay
	mode          string
	target        fivePair // initiator and responder of the affected exchange
	retry, missed bool
	first         fiveHop
	returns       map[id]fiveHop
	ready         map[fivePair]fiveEvent // local readiness of each restarted port
	losses        []fiveHop
}

func (r *eightReplay) lose(h fiveHop) {
	r.decision(h, "loss")
	r.losses = append(r.losses, h)
}

// A new HELLO on the same port requires unresolved confirmation of the
// first attempt. Only the original replacement initiator may retry.
func (r *eightReplay) retryHello(p fivePair, h fiveHop, link *fiveLink) {
	if p != r.target || r.retry || r.mode == "answer" || link.last.kind != 3 ||
		!link.last.rx.before(h.tx) || r.ready[p].node != 0 {
		r.t.Fatal("unexpected repeat HELLO", p)
	}
	if r.mode == "both" {
		if len(r.losses) != 2 || !r.losses[1].rx.before(h.tx) {
			r.t.Fatal("retry before losing both return messages")
		}
	} else if !r.missed || len(r.losses) != 1 {
		r.t.Fatal("retry without losing CONFIRM")
	}
	*link = fiveLink{start: link.start + 3_200_000}
	r.retry = true
}

func (r *eightReplay) connect(h fiveHop) {
	if h.rx.us <= 8_800_000 {
		r.sixReplay.connect(h)
		return
	}
	t := r.t
	a, b := h.tx.node, h.rx.node
	if h.kind == 2 {
		a, b = b, a
	}
	p, reverse := fivePair{a, b}, fivePair{b, a}
	link := r.probes[p]
	if link == nil {
		t.Fatal("wrong recovery initiator", p)
	}
	for _, e := range []fiveEvent{h.tx, h.rx} {
		l := r.life[e.node]
		if !l.online(e) || r.restarts[e.node] && !l.second.before(e) {
			t.Fatal("recovery outside router lifetime", e)
		}
	}
	if h.kind == 1 && link.last.frame != nil {
		r.retryHello(p, h, link)
	}
	second := p == r.target && r.retry
	if h.rx.us > 23_950_000 || !second && h.tx.us > 20_950_000 {
		t.Fatal("late recovery", p)
	}
	suppressed := r.restarts[b] && r.links[reverse] != nil
	r.admit(link, h)
	if h.kind == 1 {
		if !second && !h.tx.before(r.firstRX[a]) || h.rx.us < r.helloAt[b]+1_000_000 {
			t.Fatal("unexpected restart HELLO batch or rate", p)
		}
		r.helloAt[b] = h.rx.us
		if suppressed {
			r.decision(h, "prefer")
		}
		return
	}
	if suppressed {
		t.Fatal("answered crossed HELLO", p)
	}
	if h.kind != 3 {
		return
	}
	if p == r.target && !second {
		r.first = h
		if r.mode != "answer" && r.mode != "both" {
			// admit checked the CONFIRM transcript and signature. Only
			// the initiator commits it. No traffic may use it on the wire.
			r.lose(h)
			r.missed = true
			delete(r.sessions, h.session)
			return
		}
		if r.mode == "both" {
			// Both parties have installed this session, but both frames
			// towards the initiator will fail to reach the receiver core.
			return
		}
	}
	old := r.links[p]
	if old == nil {
		old = r.links[reverse]
	}
	if old.last.frame == nil || old.last.kind != 3 {
		t.Fatal("missing initial session", p)
	}
	if second {
		// At receipt, replay verified these against the sender's active
		// session. At the same instant, repeat with only the final session.
		probes := r.refused
		if r.mode == "both" {
			probes = r.losses
		}
		s := r.state
		s.local = nft(uint64(a))
		s.sessions = map[id]session{h.session: r.sessions[h.session]}
		for _, probe := range probes {
			s.test.Now = epoch + probe.rx.us/1_000_000
			if _, _, _, why := s.envelope(probe.frame); why != auth {
				t.Fatal("earlier route survived retry", p, why)
			}
		}
		delete(r.sessions, r.first.session)
	}
	r.stale(old.last.session, h.session, a, b)
	if r.restarts[b] {
		r.ready[reverse] = h.rx
	}
}

// A proof is a signed, direct, short-lived ROUTE. It is local to this
// port. Forwarding it as a regular suffix would fail the wave checks.
func (r *eightReplay) proof(h fiveHop) {
	p := fivePair{h.rx.node, h.tx.node}
	link := r.probes[p]
	if link == nil || link.last.frame == nil || link.last.kind != 3 ||
		link.last.session != h.session || link.last.rx.index+1 != h.tx.index ||
		!link.last.rx.before(h.tx) || r.returns[h.session].frame != nil ||
		h.path[0] != nft(uint64(h.tx.node)) || h.seq != 1 ||
		h.expires != h.issued+2 || h.issued != epoch+h.tx.us/1_000_000 {
		r.t.Fatal("unexpected return advertisement", p)
	}
	if h.rx.us > 23_950_000 || (p != r.target || !r.retry) && h.tx.us > 20_950_000 {
		r.t.Fatal("late return advertisement", p, h.tx.us, h.rx.us)
	}
	r.fresh(id(h.b[120:]))
	r.returns[h.session] = h
	if p == r.target && !r.retry && (r.mode == "answer" || r.mode == "both") {
		r.lose(h)
		return
	}
	r.ready[p] = h.rx
}

func (r *eightReplay) completeAt(e fiveEvent) bool {
	for p := range r.probes {
		if p[0] == e.node {
			established := r.ready[p]
			// This very RX may have released the pending session.
			if established.node == 0 || e.before(established) {
				return false
			}
		}
	}
	return true
}

func (r *eightReplay) advertise(h fiveHop) {
	a, b := h.tx.node, h.rx.node
	if len(h.path) == 1 && a > 2 {
		r.proof(h)
		return
	}
	r.sixReplay.advertise(h)
	if h.rx.us < 20_000_000 {
		return
	}
	if !r.completeAt(h.tx) {
		r.t.Fatal("export while provisional", a, b)
	}
	p := fivePair{b, a}
	if p == r.target && !r.retry {
		switch r.mode {
		case "answer", "both":
			if r.first.frame == nil || h.session != r.first.session ||
				r.returns[h.session].frame == nil || !r.returns[h.session].rx.before(h.rx) {
				r.t.Fatal("route from wrong recovery session", p)
			}
			if r.mode == "both" {
				r.lose(h)
				return
			}
			if r.ready[p].node == 0 {
				// The first regular ROUTE is itself evidence of receipt.
				r.ready[p] = h.rx
			}
		default:
			if !r.missed || !r.first.rx.before(h.tx) || r.restarts[a] {
				r.t.Fatal("unexpected stale advertisement", p)
			}
			// The sender retained the original session. The receiver
			// installed its provisional session when sending CONFIRM.
			s := r.state
			s.sessions = map[id]session{r.first.session: {
				ID: hx(r.first.session[:]), Transcript: hx(r.first.b[:248]), Expiry: r.first.expires,
			}}
			if _, _, _, why := s.envelope(h.frame); why != auth {
				r.t.Fatal("stale frame accepted in provisional session", p, why)
			}
			r.decision(h, "reject", auth)
			r.refused = append(r.refused, h)
			return
		}
	}
	if !r.completeAt(h.rx) {
		r.decision(h, "hold")
		r.held++
	}
}

func (r *eightReplay) check() {
	blocked := r.restarts
	if r.mode == "answer" {
		blocked = nil
	}
	proofs, lost, held, stale := 2, 1, len(blocked), 0
	switch r.mode {
	case "cross":
		proofs++
	case "both":
		proofs++
		lost++
	case "single", "passive":
		stale++
	}
	if len(r.returns) != proofs || len(r.losses) != lost || len(r.refused) != stale ||
		r.held != held || r.retry != (r.mode != "answer") || r.first.frame == nil {
		r.t.Fatal("recovery coverage", len(r.returns), len(r.losses), len(r.refused), r.held, r.retry)
	}
	var last [43]uint64
	for p := range r.probes {
		ev := r.ready[p]
		if ev.node != p[0] || ev.peer != p[1] || !r.life[p[0]].online(ev) {
			r.t.Fatal("missing local confirmation", p)
		}
		// Count each link once at the initiator's actual receipt of
		// evidence. A restarted responder shares that same end time.
		if r.restarts[p[1]] && r.links[p] == nil {
			continue
		}
		limit := uint64(20_950_000)
		if p == r.target {
			limit = 23_950_000
			if r.mode == "answer" {
				limit = 22_000_000
			}
		}
		if ev.us > limit {
			r.t.Fatal("late recovery evidence", p, ev.us)
		}
		for _, n := range p {
			if r.restarts[n] {
				last[n] = max(last[n], ev.us)
			}
		}
	}
	for n, at := range last {
		if r.restarts[n] {
			if at < r.life[n].second.us+400_000 {
				r.t.Fatal("missing restart evidence", n)
			}
			r.t.Logf("router=%d recovery_us=%d", n, at-r.life[n].second.us)
		}
	}
	r.checkWaves(sevenCase{mode: r.mode, base: 3, lane: 1, cost: 8, candidates: 11}, blocked)
}

func TestEthernetRouteEight(t *testing.T) {
	keys := map[string]bool{}
	seen := map[id]bool{}
	trial := routeTrial{"ROUTE-008", "restart", 27_250_000, 1024, 6}
	for _, mode := range []string{"single", "passive", "cross", "answer", "both"} {
		t.Run(mode, func(t *testing.T) {
			r := eightReplay{mode: mode, target: fivePair{7, 13}, returns: map[id]fiveHop{}, ready: map[fivePair]fiveEvent{}}
			r.t, r.seen = t, seen
			if mode == "passive" || mode == "answer" {
				r.target = fivePair{13, 7}
			}
			r.restarts = map[int]bool{r.target[0]: true}
			if mode == "cross" {
				r.restarts[13] = true
			}
			dir := filepath.Join("..", "..", "route-008", "evidence", mode)
			data := r.read(trial, dir, mode, r.restarts, keys)
			r.prepare()
			r.replay(data, r.connect, r.advertise)
			r.check()
		})
	}
}
