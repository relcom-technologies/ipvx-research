//go:build stacklab

package main

import (
	"path/filepath"
	"testing"
)

type sevenCase struct {
	mode                         string
	failed                       []int
	base, lane, cost, candidates int // cheapest remaining path during the outage
}

type sevenReplay struct {
	sixReplay
	probes     map[fivePair]*fiveLink
	firstRX    [43]fiveEvent
	late, held int
	refused    []fiveHop
}

// Keep the original links oriented by degree and identity. After restarting,
// either end can initiate. Neighbours that both restart must each send HELLO.
func (r *sevenReplay) prepare() {
	r.start()
	r.probes = map[fivePair]*fiveLink{}
	for p := range r.links {
		for _, pair := range []fivePair{p, {p[1], p[0]}} {
			if a := pair[0]; r.restarts[a] {
				r.probes[pair] = &fiveLink{start: r.life[a].second.us + 400_000}
			}
		}
	}
	for _, e := range r.rx {
		if r.restarts[e.node] && r.life[e.node].second.before(e) && r.firstRX[e.node].node == 0 {
			r.firstRX[e.node] = e
		}
	}
}

// These are local decisions. Each must immediately follow the signed RX.
func (r *sevenReplay) decision(h fiveHop, op string, reason ...any) {
	rx := h.rx
	ev := r.take(r.t, rx.node, append([]any{op, rx.peer, rx.hash}, reason...)...)
	if ev.index != rx.index+1 || !r.life[rx.node].online(ev) {
		r.t.Fatal("recovery decision order", op, rx)
	}
}

func (r *sevenReplay) connect(h fiveHop) {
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
	for _, e := range []fiveEvent{h.tx, h.rx} {
		l := r.life[e.node]
		if !l.online(e) || r.restarts[e.node] && !l.second.before(e) {
			t.Fatal("session outside recovery", e)
		}
	}
	retry := r.late == a && b == 3
	deadline := uint64(20_950_000)
	if retry {
		deadline = 23_950_000
	}
	if link == nil || h.rx.us > deadline {
		t.Fatal("unexpected or late recovery", p)
	}
	// In a crossed exchange only the original initiator continues.
	suppressed := r.restarts[b] && r.links[reverse] != nil
	r.admit(link, h)
	if h.kind == 1 {
		if !retry && !h.tx.before(r.firstRX[a]) {
			t.Fatal("first HELLO batch interrupted", p)
		}
		if h.rx.us < r.helloAt[b]+1_000_000 {
			if r.late != 0 || b != 3 || !r.restarts[4] || !r.restarts[5] {
				t.Fatal("unexpected rate rejection", p)
			}
			r.discard(h, true)
			r.late = a
			*link = fiveLink{start: link.start + 3_200_000}
			return
		}
		r.helloAt[b] = h.rx.us
		if suppressed {
			r.decision(h, "prefer")
		}
		return
	}
	if suppressed {
		t.Fatal("response to suppressed HELLO", p)
	}
	if h.kind == 3 {
		old := r.links[p]
		if old == nil {
			old = r.links[reverse]
		}
		if old.last.frame == nil || old.last.kind != 3 {
			t.Fatal("missing initial session", p)
		}
		if retry {
			// Replay already authenticated each refused frame with the
			// sender's old session at its actual arrival. At the same
			// time, check again with just the replacement session.
			s := r.state
			s.local = nft(uint64(a))
			s.sessions = map[id]session{h.session: r.sessions[h.session]}
			for _, probe := range r.refused {
				s.test.Now = epoch + probe.rx.us/1_000_000
				if _, _, _, why := s.envelope(probe.frame); probe.session != old.last.session || why != auth {
					t.Fatal("late old advertisement survived replacement", p, why)
				}
			}
		}
		r.stale(old.last.session, h.session, a, b)
	}
}

func (r *sevenReplay) advertise(h fiveHop) {
	r.sixReplay.advertise(h)
	if h.rx.node != r.late || r.probes[fivePair{r.late, 3}].last.frame != nil {
		return
	}
	if h.tx.node == 3 {
		// The sender still has the old session, validated by replay.
		// The restarted receiver has none for this port.
		s := r.state
		s.sessions = nil
		if _, _, _, why := s.envelope(h.frame); why != auth {
			r.t.Fatal("route accepted before session restoration")
		}
		r.decision(h, "reject", auth)
		r.refused = append(r.refused, h)
	} else {
		peer := r.probes[fivePair{r.late, h.tx.node}]
		if peer == nil || peer.last.frame == nil || peer.last.kind != 3 || peer.last.session != h.session {
			r.t.Fatal("hold without restored ingress")
		}
		r.decision(h, "hold")
		r.held++
	}
}

func (r *sevenReplay) check(c sevenCase) {
	r.checkWaves(c, map[int]bool{r.late: true})
}

func (r *sevenReplay) checkWaves(c sevenCase, incomplete map[int]bool) {
	t := r.t
	changed := 0
	for p, link := range r.links {
		if link.last.frame == nil || link.last.kind != 3 {
			t.Fatal("incomplete initial session", p)
		}
		if r.restarts[p[0]] || r.restarts[p[1]] {
			changed++
		}
	}
	for p, link := range r.probes {
		want := byte(3)
		if r.restarts[p[1]] && r.links[p] == nil {
			want = 1
		}
		if link.last.frame == nil || link.last.kind != want {
			t.Fatal("unfinished recovery", p)
		}
	}
	if r.dropped == 0 || r.rejected == 0 || r.replaced != changed ||
		c.mode == "shared" && (r.late == 0 || r.held == 0 || len(r.refused) == 0) {
		t.Fatal("recovery coverage")
	}
	for w, routes := range r.routes {
		want := 0
		for key := range r.suffixes {
			// Frames still reach a failed or partially restored receiver,
			// but no longer suffix can be exported through that router.
			blocked := false
			for i := 1; i < len(key)-1; i++ {
				n := int(key[i])
				if (w == 2 || w == 3) && r.restarts[n] || w == 4 && incomplete[n] {
					blocked = true
					break
				}
			}
			if !blocked {
				want++
				if routes[key].frame == nil {
					t.Fatal("missing route", w, []byte(key))
				}
			}
		}
		if len(routes) != want {
			t.Fatal("unexpected propagation", w)
		}
	}
	for j, dt := range []uint64{300_000, 8_200_000, 17_200_000, 23_200_000} {
		base, lane, cost, count := 3, 0, 7, 12
		switch j {
		case 0:
			cost, count = 0, 0
		case 2:
			base, lane, cost, count = c.base, c.lane, c.cost, c.candidates
		}
		for _, src := range []int{1, 2} {
			r.exchangeLane(src, j, r.life[src].first.us+dt, base, lane, cost, count)
		}
	}
	if len(r.packets) != 0 || len(r.actions) != 0 {
		t.Fatal("unaccounted packet or report action")
	}
}

func TestEthernetRouteSeven(t *testing.T) {
	keys := map[string]bool{}
	seen := map[id]bool{}
	trial := routeTrial{"ROUTE-007", "restart", 27_250_000, 1024, 6}
	for _, c := range []sevenCase{
		{"single", []int{7}, 3, 1, 8, 11},
		{"passive", []int{13}, 3, 1, 8, 11},
		{"cross", []int{7, 13}, 3, 1, 8, 11},
		{"shared", []int{4, 5}, 3, 4, 11, 8},
		{"branch", []int{3, 4}, 23, 0, 14, 6},
	} {
		t.Run(c.mode, func(t *testing.T) {
			r := sevenReplay{sixReplay: sixReplay{fiveReplay: fiveReplay{t: t, seen: seen}, restarts: map[int]bool{}}}
			for _, n := range c.failed {
				r.restarts[n] = true
			}
			dir := filepath.Join("..", "..", "route-007", "evidence", c.mode)
			data := r.read(trial, dir, c.mode, r.restarts, keys)
			r.prepare()
			r.replay(data, r.connect, r.advertise)
			r.check(c)
		})
	}
}
