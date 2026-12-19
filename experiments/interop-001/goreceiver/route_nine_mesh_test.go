//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// A transit actor uses the ordinary STACK wire builders with the ROUTE
// registry and configured links. Its keys never leave this Go process.
type nineRouter struct {
	*actor
	left, right []int
	counts      [7]int
}

func nineTransit(n int, left, right []int) *nineRouter {
	keys := newActor(3)
	a := &actor{n: n, key: keys.key, public: keys.public, links: map[int]*sessionLink{}, pending: map[uint64]queued{}}
	for _, side := range [][]int{left, right} {
		for _, peer := range side {
			a.links[peer] = &sessionLink{}
		}
	}
	return &nineRouter{actor: a, left: left, right: right}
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
	Connected bool
	Frames    []nineTX
}

func (a *nineRouter) step(event nineEvent) nineResult {
	peer := event.Peer
	link := a.links[peer]
	demand(link != nil && event.US <= 27000000 && event.US/1000 >= a.ms, "event")
	a.ms = event.US / 1000
	a.view.test.Now = a.now()
	result := nineResult{Frames: []nineTX{}}
	send := func(m meta) {
		q := a.take(m["ticket"].(uint64))
		a.counts[q.raw[20]]++
		result.Frames = append(result.Frames, nineTX{q.peer, hx(q.raw)})
	}
	if event.Frame == "" {
		// A scheduled retry replaces only this port's unanswered HELLO.
		demand(link.id == (id{}) && link.challenge == nil, auth)
		if link.hello != nil {
			demand(a.ms-link.since >= 3200, "early retry")
			link.hello = nil
		}
		send(a.hello(peer))
		return result
	}
	raw := unhex(event.Frame)
	f, code := decode(raw, a.view.profile)
	success(code)
	demand(bytes.Equal(f.srcMAC, mac(peer)), auth)
	if f.kind >= 4 {
		demand(f.session == link.id && link.id != (id{}), auth)
	}
	a.view.hello, a.view.challenge = link.hello, link.challenge
	action, code := a.view.receive(raw)
	success(code)
	switch f.kind {
	case 1, 2, 3:
		if m := a.handUntil(peer, f, epoch+200); m != nil {
			send(m.(meta))
		}
	case 4:
		demand(action == "CACHE_ROUTE", routeError)
		for _, port := range a.links {
			demand(port.id != (id{}), auth)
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
	result.Connected = link.id != (id{})
	return result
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
			var public [][]string
			for _, n := range []int{3, 8} {
				a := routers[n]
				public = append(public, []string{hx(a.public[0][:]), hx(a.public[1][:])})
			}
			write(public)
			var roster [][]string
			read(&roster)
			if len(roster) != 42 {
				t.Fatal("wrong registry size")
			}
			for n, a := range routers {
				r := fiveReplay{t: t}
				r.setup(roster, map[string]bool{})
				r.local, r.floors = nft(uint64(n)), map[id]uint64{}
				entry := r.nodes[r.local].original
				if entry.Signing != hx(a.public[0][:]) || entry.Encryption != hx(a.public[1][:]) {
					t.Fatal("wrong public registration", n)
				}
				a.view, a.trust.Profile = &r.state, [32]byte(r.profile)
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
				write(a.step(event))
			}
			finish()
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
}
