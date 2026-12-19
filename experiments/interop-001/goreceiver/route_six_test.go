//go:build stacklab

package main

import (
	"path/filepath"
	"testing"
)

// Local clocks, packet captures and signed observations have a common
// measurement origin. The router's timers start at its actual boot.
type sixLife struct {
	first, halt, down, second, finish fiveEvent
}

func (l sixLife) online(e fiveEvent) bool {
	return l.first.before(e) && e.before(l.finish) &&
		(l.halt.node == 0 || e.before(l.halt) || l.second.before(e))
}

type sixReplay struct {
	fiveReplay
	life                        [43]sixLife
	helloAt                     [43]uint64
	restarts                    map[int]bool
	dropped, rejected, replaced int
}

func (r *sixReplay) start() {
	t := r.t
	for n := 1; n <= 42; n++ {
		due := uint64(100_000 + 40_000*((37*n)%43))
		if n <= 2 {
			due = []uint64{0, 2_200_000, 2_450_000}[n]
		}
		l := &r.life[n]
		l.first = r.take(t, n, "boot", 0)
		if l.first.us < due || l.first.us > due+250_000 {
			t.Fatal("initial boot", n)
		}
		generation := 0
		if r.restarts[n] {
			generation++
			l.halt = r.take(t, n, "halt", 0)
			l.down = r.take(t, n, "down", 9)
			l.second = r.take(t, n, "boot", 1)
			if l.halt.us < 13_600_000 || l.halt.us > 13_850_000 ||
				l.down.index != l.halt.index+1 || l.down.us > 13_900_000 ||
				l.second.us < l.down.us+6_500_000 || l.second.us > l.down.us+6_750_000 {
				t.Fatal("router replacement", n)
			}
		}
		l.finish = r.take(t, n, "finish", generation)
		if l.finish.us < 27_000_000 {
			t.Fatal("early exit", n)
		}
	}
	for _, tx := range r.tx {
		if !r.life[tx.node].online(tx) {
			t.Fatal("transmission outside router lifetime", tx)
		}
	}
	// Orient each link once using degree, then numeric node identity.
	var degree [43]int
	for pair := range r.links {
		degree[pair[0]]++
		degree[pair[1]]++
	}
	links := map[fivePair]*fiveLink{}
	for pair := range r.links {
		a, b := pair[0], pair[1]
		if degree[a] < degree[b] || degree[a] == degree[b] && a > b {
			a, b = b, a
		}
		links[fivePair{a, b}] = &fiveLink{start: r.life[a].first.us + 100_000}
	}
	r.links = links
}

// A discarded ingress is still on the wire and in both signed logs.
// Require the decision immediately after that exact reception.
func (r *sixReplay) discard(h fiveHop, limited bool) {
	var ev fiveEvent
	if limited {
		ev = r.take(r.t, h.rx.node, "reject", h.rx.peer, h.rx.hash, denied)
		r.rejected++
	} else {
		ev = r.take(r.t, h.rx.node, "drop", h.rx.peer, h.rx.hash)
		if h.kind == 1 {
			r.dropped++
		}
	}
	l := r.life[h.rx.node]
	if ev.index != h.rx.index+1 || !ev.before(l.finish) || l.online(ev) != limited ||
		!limited && !ev.before(l.first) && (l.down.node == 0 || !l.down.before(ev) || !ev.before(l.second)) {
		r.t.Fatal("discard order", ev)
	}
}

// Compare acceptance at the same time and with empty replay floors.
// Use a previously captured incoming advertisement in each direction.
// Only the session table changes. Neither probe goes on the wire.
func (r *sixReplay) stale(old, current id, a, b int) {
	t := r.t
	for _, endpoints := range []fivePair{{a, b}, {b, a}} {
		var probe fiveHop
		for _, h := range r.routes[1] {
			if h.tx.node == endpoints[0] && h.rx.node == endpoints[1] && h.rx.us > probe.rx.us {
				probe = h
			}
		}
		if probe.frame == nil || probe.session != old {
			t.Fatal("missing old advertisement", endpoints)
		}
		s := r.state
		s.local = nft(uint64(endpoints[1]))
		s.floors = nil
		s.sessions = map[id]session{old: r.sessions[old]}
		start, end, expiry, why := s.envelope(probe.frame)
		if why != "" || s.valid(probe.frame, expiry) != "" || s.member(probe.sender, start, nil, 0) != "" ||
			s.member(s.local, end, nil, 0) != "" || !s.neighbors(probe.sender, s.local) || s.path(probe.frame) != "" {
			t.Fatal("old-session positive control", endpoints)
		}
		s.sessions = map[id]session{current: r.sessions[current]}
		if _, _, _, why = s.envelope(probe.frame); why != auth {
			t.Fatal("old frame survived restart", endpoints, why)
		}
	}
	delete(r.sessions, old)
	r.replaced++
}

func (r *sixReplay) connect(h fiveHop) {
	t := r.t
	a, b := h.tx.node, h.rx.node
	if h.kind == 2 {
		a, b = b, a
	}
	link := r.links[fivePair{a, b}]
	if link == nil {
		t.Fatal("wrong initiator", a, b)
	}
	reboot := r.life[a].second
	replacement := reboot.node != 0 && reboot.before(h.tx)
	if !replacement && h.rx.us > 8_800_000 || replacement && h.rx.us > 20_950_000 {
		t.Fatal("late session", a, b)
	}
	if replacement && h.kind == 1 {
		if link.last.frame == nil || link.last.kind != 3 || link.last.rx.us > 8_800_000 {
			t.Fatal("missing first session", a, b)
		}
		*link = fiveLink{start: reboot.us + 100_000}
	}
	r.admit(link, h)
	if h.kind == 1 {
		present := r.life[b].online(h.rx)
		limited := present && r.helloAt[b] != 0 && h.rx.us < r.helloAt[b]+1_000_000
		if !present || limited {
			r.discard(h, limited)
			*link = fiveLink{start: link.start + 3_200_000}
			return
		}
		r.helloAt[b] = h.rx.us
	} else if !r.life[h.rx.node].online(h.rx) {
		t.Fatal("response while offline")
	}
	if replacement && h.kind == 3 {
		for _, prior := range r.routes[1] {
			if prior.tx.node == a && prior.rx.node == b {
				r.stale(prior.session, h.session, a, b)
				return
			}
		}
		t.Fatal("replacement without old traffic", a, b)
	}
}

func (r *sixReplay) advertise(h fiveHop) {
	src := h.path[len(h.path)-1][31]
	if src != 1 && src != 2 {
		r.t.Fatal("unexpected route origin")
	}
	first := r.life[src].first.us + 6_800_000
	if h.tx.us < first {
		r.t.Fatal("early route")
	}
	w := (h.tx.us - first) / 3_000_000
	start := first + w*3_000_000
	if w >= 6 || h.rx.us > start+1_000_000 || h.expires != h.issued+30 {
		r.t.Fatal("route schedule")
	}
	if !r.life[h.rx.node].online(h.rx) {
		r.discard(h, false)
	}
	r.recordRoute(h, int(w), start)
}

func (r *sixReplay) check() {
	t := r.t
	if r.dropped == 0 || r.rejected == 0 || r.replaced != 4*len(r.restarts) {
		t.Fatal("retry and replacement coverage")
	}
	for pair, link := range r.links {
		if link.last.frame == nil || link.last.kind != 3 || (link.last.rx.us > 8_800_000) != r.restarts[pair[0]] {
			t.Fatal("unfinished session", pair)
		}
	}
	for w, routes := range r.routes {
		want := 0
		for key := range r.suffixes {
			// The absent router's neighbour still sends to it.
			// No router can export a suffix through the failed node.
			reachable := true
			if w == 2 || w == 3 {
				for i := 1; i < len(key)-1; i++ {
					if r.restarts[int(key[i])] {
						reachable = false
					}
				}
			}
			if reachable {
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
		base, cost, count := 3, 7, 12
		if j == 0 || j == 2 && len(r.restarts) == 2 {
			cost, count = 0, 0
		} else if j == 2 && len(r.restarts) == 1 {
			base, cost, count = 23, 14, 6
		}
		for _, src := range []int{1, 2} {
			r.exchange(src, j, r.life[src].first.us+dt, base, cost, count)
		}
	}
	if len(r.packets) != 0 || len(r.actions) != 0 {
		t.Fatal("unaccounted packet or report action")
	}
}

func TestEthernetRouteSix(t *testing.T) {
	keys := map[string]bool{}
	seen := map[id]bool{}
	trial := routeTrial{"ROUTE-006", "restart", 27_250_000, 1024, 6}
	for _, mode := range []string{"steady", "left", "right", "split"} {
		t.Run(mode, func(t *testing.T) {
			r := sixReplay{fiveReplay: fiveReplay{t: t, seen: seen}, restarts: map[int]bool{}}
			switch mode {
			case "left":
				r.restarts[3] = true
			case "right":
				r.restarts[22] = true
			case "split":
				r.restarts[3], r.restarts[42] = true, true
			}
			dir := filepath.Join("..", "..", "route-006", "evidence", mode)
			data := r.read(trial, dir, mode, r.restarts, keys)
			r.start()
			r.replay(data, r.connect, r.advertise)
			r.check()
		})
	}
}
