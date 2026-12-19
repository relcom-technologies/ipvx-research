//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/relcom-technologies/ipvx-research/experiments/interop-001/goreceiver/routeattempt"
)

// A transit actor uses the ordinary STACK wire builders with the ROUTE
// registry and configured links. Its keys never leave this Go process.
type nineRouter struct {
	*nineLinks
	left, right                []int
	counts                     [7]int
	checkpoint                 []byte
	transitions                nineTransitions
	us, lastControl, lastHello uint64
	credit                     uint64
}

type nineTransitions struct {
	Boots, Installs, Replacements, Direct int
}

func nineTransit(n int, left, right []int) *nineRouter {
	keys := newActor(3)
	return &nineRouter{nineLinks: &nineLinks{actor: &actor{n: n, key: keys.key, public: keys.public}}, left: left, right: right}
}

// Create a new volatile router on each boot. Only the local registration,
// its saved public checkpoint and the observer's counts survive.
func (a *nineRouter) boot(t *testing.T, roster [][]string) {
	r := fiveReplay{t: t}
	r.setup(roster, map[string]bool{})
	r.local, r.floors = nft(uint64(a.n)), map[id]uint64{}
	entry := r.nodes[r.local].original
	if entry.Signing != hx(a.public[0][:]) || entry.Encryption != hx(a.public[1][:]) {
		t.Fatal("wrong public registration", a.n)
	}
	restart := a.checkpoint != nil
	if restart {
		a.finished(t)
		if !bytes.Equal(a.checkpoint, r.test.C.bytes()) {
			t.Fatal("checkpoint changed")
		}
	}
	a.checkpoint = r.test.C.bytes()
	a.transitions.Boots++
	fresh := &actor{n: a.n, key: a.key, public: a.public, view: &r.state, links: map[int]*sessionLink{}, pending: map[uint64]queued{}}
	fresh.trust.Profile = [32]byte(r.profile)
	a.nineLinks = &nineLinks{actor: fresh, ports: map[int]*ninePort{}, recovering: restart}
	a.us, a.lastControl, a.lastHello, a.credit = 0, 0, 0, 32000000
	// This static registry has one outbound edge per configured neighbour.
	degree := map[int]int{}
	for _, e := range r.edges {
		degree[int(e.original.From)]++
	}
	for _, side := range [][]int{a.left, a.right} {
		for _, peer := range side {
			demand(r.neighbors(r.local, nft(uint64(peer))), denied)
			a.links[peer] = &sessionLink{}
			a.ports[peer] = &ninePort{preferred: degree[a.n] > degree[peer] || (degree[a.n] == degree[peer] && a.n < peer)}
		}
	}
	demand(len(a.links) == degree[a.n] && len(a.links) <= 4, denied)
}

func (a *nineRouter) finished(t *testing.T) {
	t.Helper()
	if !a.ready() || len(a.pending) != 0 {
		t.Fatal("unfinished router", a.n)
	}
	for _, p := range a.ports {
		if p.attempt != (routeattempt.Slot{}) || p.next.hello != nil || p.next.challenge != nil {
			t.Fatal("unfinished handshake", a.n)
		}
	}
}

// Prepend this router and one directed edge, preserving the original
// checkpoint, nonce, timestamps, nodes, edges and all suffix signatures.
func (a *nineRouter) extend(peer, target int, f *frame) meta {
	n := len(f.path)
	demand(n < 8 && f.path[0] == nft(uint64(peer)), routeError)
	edge := meshID("edge", a.n, peer)
	demand(a.view.allowed(a.view.edges[edge], a.view.local, f.sender), denied)
	b := append(a.sequence(target), f.b[40:168]...)
	b = append(b, byte(n+1), 0, 0, 0)
	b = add64(addNode(b, a.n), 1)
	b = append(b, f.b[172:172+40*n]...)
	b = add64(addID(b, edge), 1)
	b = append(b, f.edges...)
	sig := ed25519.Sign(a.key, input("route-node", a.view.profile, b[40:169], b[172:]))
	b = append(b, sig...)
	end := len(f.b) - 64
	b = append(b, f.b[end-64*n:end]...)
	return a.control(target, 4, "route-link", b)
}

type nineEvent struct {
	Op         string
	Node, Peer int
	US         uint64
	Frame      string
	Done       bool
	Frames     int
	Events     int
	Trace      string
}

type nineTX struct {
	Peer  int
	Frame string
}

type nineResult struct {
	Ready             bool
	Probes            []int
	Disposition, Code string
	Frames            []nineTX
}

// Copy borrowed bytes as strings so later buffer reuse cannot change a snapshot.
type nineActive struct {
	sid            id
	record         session
	sent, received uint64
	hasFloor       bool
}

type nineSnapshot struct {
	current          nineActive
	slot             routeattempt.Slot
	hello, challenge string
	since            uint64
	provisional      id
	answered         bool
}

func (a *nineRouter) snapshot() map[int]nineSnapshot {
	links := map[int]nineSnapshot{}
	for peer, link := range a.links {
		p := a.ports[peer]
		floor, ok := a.view.floors[link.id]
		links[peer] = nineSnapshot{
			current: nineActive{link.id, a.view.sessions[link.id], link.sent, floor, ok},
			slot:    p.attempt, hello: string(p.next.hello), challenge: string(p.next.challenge),
			since: p.next.since, provisional: p.provisional, answered: p.answered,
		}
	}
	return links
}

// Run this after every handshake event, including outgoing probes, rejected
// input and a suppressed response. Only a completed exchange may replace
// the active session. Pending state on every other port stays untouched.
func (a *nineRouter) checkChange(peer int, before map[int]nineSnapshot, result *nineResult) {
	after := a.snapshot()
	for other, prior := range before {
		now := after[other]
		if other != peer || result.Disposition != "" {
			demand(prior == now, "unexpected port state change")
			continue
		}
		if now.current.sid == prior.current.sid {
			demand(prior.current == now.current, "changed active link during negotiation")
			continue
		}
		a.transitions.Installs++
		if prior.current.sid != (id{}) {
			a.transitions.Replacements++
		}
		demand(now.slot == (routeattempt.Slot{}) && now.hello == "" && now.challenge == "" && now.since == 0, "pending reply after install")
		demand(!now.current.hasFloor && now.current.sent <= 1, "fresh sequence")
	}
}

// The reports cover wire behaviour. Check the in-memory maps separately.
func (a *nineRouter) observe(result *nineResult) {
	result.Ready = a.ready()
	result.Probes = []int{}
	demand(a.view.hello == nil && a.view.challenge == nil && len(a.pending) == 0, "retained input or output")
	live := map[id]bool{}
	for peer, link := range a.links {
		if a.probeDue(peer) {
			result.Probes = append(result.Probes, peer)
		}
		if link.id != (id{}) {
			_, ok := a.view.sessions[link.id]
			demand(ok && !live[link.id], "unbound or repeated link")
			live[link.id] = true
		}
	}
	demand(len(live) == len(a.view.sessions), "retired session retained")
	for sid := range a.view.floors {
		demand(live[sid], "retired sequence floor retained")
	}
}

// The existing BCP ingress budget is 32 frames with 16 credits per second,
// and at most one incoming HELLO per second. Count in microseconds.
func (a *nineRouter) consume(kind byte) bool {
	if kind > 4 {
		return true
	}
	a.credit = min(uint64(32000000), a.credit+16*(a.us-a.lastControl))
	a.lastControl = a.us
	demand(a.credit >= 1000000, denied)
	a.credit -= 1000000
	if kind == 1 {
		if a.lastHello != 0 && a.us-a.lastHello < 1000000 {
			return false
		}
		a.lastHello = a.us
	}
	return true
}

func (a *nineRouter) step(event nineEvent) (result nineResult) {
	demand(a.view != nil && event.US <= 27000000 && event.US >= a.us, "event")
	a.us, a.ms = event.US, event.US/1000
	a.view.test.Now = a.now()
	result.Frames = []nineTX{}
	defer a.observe(&result)
	if event.Op == "boot" {
		return
	}
	peer := event.Peer
	link := a.links[peer]
	demand(link != nil, "unknown link")
	send := func(m meta) {
		q := a.take(m["ticket"].(uint64))
		a.counts[q.raw[20]]++
		result.Frames = append(result.Frames, nineTX{q.peer, hx(q.raw)})
	}
	if event.Op == "hello" {
		defer a.checkChange(peer, a.snapshot(), &result)
		send(a.probe(peer))
		return
	}
	demand(event.Op == "rx", "event kind")
	raw := unhex(event.Frame)
	f, code := decode(raw, a.view.profile)
	success(code)
	demand(bytes.Equal(f.srcMAC, mac(peer)), auth)
	if f.kind <= 3 {
		defer a.checkChange(peer, a.snapshot(), &result)
	}
	if !a.consume(f.kind) {
		result.Disposition, result.Code = "reject", denied
		return
	}
	p := a.ports[peer]
	if f.kind >= 4 && (f.session != link.id || link.id == (id{})) {
		// Record the normal refusal only. The public replay checks the
		// old-session binding without exposing it to this router.
		demand(f.kind == 4 && a.recovering && (p.provisional != (id{}) || link.id == (id{})), auth)
		result.Disposition, result.Code = "reject", auth
		return
	}
	action, code := a.admit(peer, raw)
	if code != "" && (f.kind == 2 || f.kind == 3) {
		result.Disposition, result.Code = "reject", code
		return
	}
	success(code)
	switch f.kind {
	case 1, 2, 3:
		m, op := a.handshake(peer, f)
		result.Disposition = op
		if m != nil {
			if m["kind"].(byte) == 4 {
				a.transitions.Direct++
			}
			send(m)
		}
	case 4:
		demand(action == "CACHE_ROUTE", routeError)
		if ok, op := a.route(peer, f); !ok {
			result.Disposition = op
			return
		}
		targets := a.right
		if f.path[len(f.path)-1] == nft(2) {
			targets = a.left
		} else {
			demand(f.path[len(f.path)-1] == nft(1), routeError)
		}
		for _, target := range targets {
			demand(target != peer, routeError)
			send(a.extend(peer, target, f))
		}
	case 5, 6:
		i := int(f.hop[40]) + 1
		demand(action == "FORWARD" && i+1 < len(f.path) && f.path[i] == a.view.local, routeError)
		next := f.path[i+1]
		target := int(next[31])
		demand(nft(uint64(target)) == next && a.links[target] != nil, routeError)
		send(a.wrap(target, f.header, f.immutable, byte(i)))
	default:
		panic(labFailure("unexpected message kind"))
	}
	return
}

func TestRouteNineMixedMesh(t *testing.T) {
	var results map[string]struct {
		Frames, Events   int
		Trace            string
		Router3, Router8 []int
	}
	raw, err := os.ReadFile("../../route-009/mixed-results.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &results); err != nil || len(results) != 5 {
		t.Fatal("invalid mixed results", err)
	}
	// The first observations were checked against an all-Python queue.
	var expectedChanges map[string]map[int]nineTransitions
	raw, err = os.ReadFile("../../route-009/recovery-results.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &expectedChanges); err != nil || len(expectedChanges) != len(results) {
		t.Fatal("invalid recovery results", err)
	}
	for mode := range results {
		for _, n := range []int{4, 7, 13, 19} {
			if expectedChanges[mode][n].Boots == 0 {
				t.Fatal("missing recovery counts", mode, n)
			}
		}
	}
	for _, layout := range []string{"transit", "go7", "go13"} {
		t.Run(layout, func(t *testing.T) {
			for _, mode := range []string{"single", "passive", "cross", "answer", "both"} {
				t.Run(mode, func(t *testing.T) {
					want, ok := results[mode]
					if !ok {
						t.Fatal("missing scenario")
					}
					write, read, finish := ninePeer(t, "mixed_mesh.py", mode)
					routers := map[int]*nineRouter{
						3: nineTransit(3, []int{1}, []int{4, 5, 6}),
						8: nineTransit(8, []int{4}, []int{14}),
					}
					switch layout {
					case "go7":
						routers[7] = nineTransit(7, []int{4}, []int{13})
						routers[19] = nineTransit(19, []int{13, 14}, []int{22})
					case "go13":
						routers[4] = nineTransit(4, []int{3}, []int{7, 8})
						routers[13] = nineTransit(13, []int{7}, []int{19})
					}
					public := map[int][]string{}
					for n, a := range routers {
						public[n] = []string{hx(a.public[0][:]), hx(a.public[1][:])}
					}
					write(public)
					var roster [][]string
					read(&roster)
					if len(roster) != 42 {
						t.Fatal("wrong registry size")
					}
					for {
						var event nineEvent
						read(&event)
						if event.Done {
							t.Logf("%d frames, %d events, normalized trace SHA-256 %s", event.Frames, event.Events, event.Trace)
							if event.Frames != want.Frames || event.Events != want.Events || event.Trace != want.Trace {
								t.Fatal("normalized event or frame history changed")
							}
							break
						}
						a := routers[event.Node]
						if a == nil {
							t.Fatal("unknown router")
						}
						if event.Op == "boot" {
							a.boot(t, roster)
						}
						write(a.step(event))
					}
					finish()
					for n, a := range routers {
						a.finished(t)
						if expected, found := expectedChanges[mode][n]; found {
							t.Logf("router %d: %+v", n, a.transitions)
							if a.transitions != expected {
								t.Fatalf("router %d transitions %+v, want %+v", n, a.transitions, expected)
							}
						}
					}
					for _, n := range []int{3, 8} {
						a := routers[n]
						t.Logf("router %d: transmissions by kind %v", n, a.counts[1:])
						expected := want.Router3
						if n == 8 {
							expected = want.Router8
						}
						if len(a.pending) != 0 || !slices.Equal(a.counts[1:], expected) {
							t.Fatal("missing or unexpected transmission", n)
						}
					}
				})
			}
		})
	}
}
