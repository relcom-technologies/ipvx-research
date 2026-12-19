//go:build stacklab

package main

import (
	"crypto/ed25519"

	"github.com/relcom-technologies/ipvx-research/experiments/interop-001/goreceiver/routeattempt"
)

// Keep authenticated session state in actor.links. A new transcript can
// coexist with it until both ordinary admission and the slot check succeed.
type ninePort struct {
	attempt             routeattempt.Slot
	next                sessionLink
	startedUS           uint64 // Queue time of the send that opened this attempt.
	provisional         id
	preferred, answered bool
}

type nineLinks struct {
	*actor
	us         uint64
	ports      map[int]*ninePort
	recovering bool
}

func (a *nineLinks) ready() bool {
	for peer, p := range a.ports {
		if a.links[peer].id == (id{}) || p.provisional != (id{}) {
			return false
		}
	}
	return true
}

func (a *nineLinks) probeDue(peer int) bool {
	p := a.ports[peer]
	empty := a.links[peer].id == (id{})
	if !a.recovering {
		return p.preferred && empty
	}
	return p.provisional != (id{}) || (empty && !p.answered)
}

// Queueing is the send boundary in this serialized lab. An I/O failure
// stops the whole run before another event can be processed.
func (a *nineLinks) probe(peer int) meta {
	p := a.ports[peer]
	demand(a.probeDue(peer), denied)
	var next sessionLink
	m := a.helloOn(peer, &next)
	p.next, p.startedUS = next, a.us
	demand(p.attempt.Start(routeattempt.Challenge, id(next.hello[40:])), auth)
	return m
}

func nineBinding(f *frame) id {
	if f.kind == 2 {
		return id(f.b[80:])
	}
	return f.session
}

// Diagnose a nonmatching reply without granting it any admission. A
// signature failure must never be reported as a superseded attempt.
func (a *nineLinks) obsoleteReply(peer int, f *frame) string {
	if code := a.view.authenticateHandshake(f); code != "" {
		return code
	}
	signer := id(f.b)
	if f.kind == 2 {
		signer = id(f.b[32:])
	}
	if signer != nft(uint64(peer)) {
		return auth
	}
	if code := a.view.valid(f, 0); code != "" {
		return code
	}
	// admission checks registry policy only. It never installs state.
	_, code := a.view.admission(f)
	return code
}

// Use only the transcript of this ingress. Never carry the verifier's
// borrowed references across an event, a port switch or a restart.
func (a *nineLinks) admit(peer int, raw []byte) (string, string) {
	p := a.ports[peer]
	a.view.hello, a.view.challenge = p.next.hello, p.next.challenge
	defer func() { a.view.hello, a.view.challenge = nil, nil }()
	return a.view.receive(raw)
}

// This one-node ROUTE is local evidence for the restarting initiator.
func (a *nineLinks) direct(peer int) meta {
	b := append(a.sequence(peer), a.view.test.C.bytes()...)
	b = addID(b, randomID())
	b = add64(add64(b, a.now()), a.now()+2)
	b = append(b, 1, 0, 0, 0)
	b = add64(addNode(b, a.n), 1)
	sig := ed25519.Sign(a.key, input("route-node", a.view.profile, b[40:169], b[172:]))
	return a.control(peer, 4, "route-link", append(b, sig...))
}

// Called only after admit has checked the peer, transcript, signature,
// registry, clock and policy. A declined crossing never replaces the slot.
func (a *nineLinks) handshake(peer int, f *frame) (meta, string) {
	p, current := a.ports[peer], a.links[peer]
	if f.kind == 1 {
		demand(id(f.b) == nft(uint64(peer)), auth)
		if a.recovering && current.id == (id{}) && p.preferred {
			return nil, "prefer"
		}
		var next sessionLink
		m := a.handOn(peer, f, &next, epoch+200).(meta)
		p.next, p.startedUS = next, a.us
		demand(p.attempt.Start(routeattempt.Confirm, id(next.challenge[248:])), auth)
		if a.recovering && !p.preferred {
			p.answered = true
		}
		return m, ""
	}
	binding := nineBinding(f)
	// The shared STACK builder uses milliseconds. Enforce the inclusive
	// port lifetime on the original monotonic clock before installation.
	// An authentic reply can be outside the attempt despite matching it.
	if !p.attempt.Matches(f.kind, binding) || a.us < p.startedUS || a.us-p.startedUS > 5_000_000 {
		return nil, "superseded"
	}

	// handOn installs only the checked candidate. Retire the old session
	// and sequence floor before any output can use the new link.
	next := p.next
	m := a.handOn(peer, f, &next, epoch+200)
	demand(next.id == f.session && next.sent == 0 && p.attempt.Complete(f.kind, binding), auth)
	p.next, p.startedUS = sessionLink{}, 0
	old := current.id
	if old != (id{}) {
		delete(a.view.sessions, old)
		delete(a.view.floors, old)
	}
	*current = next
	p.provisional = id{}
	if f.kind == 2 {
		if a.recovering {
			p.provisional = next.id
		}
		return m.(meta), ""
	}
	if a.recovering || old != (id{}) {
		return a.direct(peer), ""
	}
	return nil, ""
}

func (a *nineLinks) route(peer int, f *frame) (forward bool, op string) {
	p := a.ports[peer]
	if p.provisional != (id{}) {
		demand(p.provisional == f.session && a.links[peer].id == f.session, auth)
		p.provisional = id{}
	}
	if len(f.path) == 1 && f.seq == 1 && f.expires == f.issued+2 {
		return false, ""
	}
	if !a.ready() {
		return false, "hold"
	}
	return true, ""
}
