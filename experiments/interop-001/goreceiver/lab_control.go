//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
)

func add64(b []byte, n uint64) []byte { return binary.BigEndian.AppendUint64(b, n) }
func add16(b []byte, n int) []byte {
	demand(n >= 0 && n <= 65535, malformed)
	return binary.BigEndian.AppendUint16(b, uint16(n))
}
func addID(b []byte, key id) []byte  { return append(b, key[:]...) }
func addNode(b []byte, n int) []byte { return addID(b, nft(uint64(n))) }
func (a *actor) header(kind byte, size int) []byte {
	demand(size >= 44 && size <= 1500, "PACKET_TOO_LARGE")
	b := append([]byte("BCP0"), 0, 2, kind, 0)
	b = append(add16(b, size), 0, 0)
	return append(b, a.trust.Profile[:]...)
}
func (a *actor) queue(peer int, payload []byte) meta {
	demand(a.links[peer] != nil && len(a.pending) < 8 && len(payload) <= 1500, denied)
	dst := mac(peer)
	if payload[6] == 1 {
		dst = bytes.Repeat([]byte{255}, 6)
	}
	wire := append(dst, mac(a.n)...)
	wire = append(wire, 0x88, 0xb5)
	wire = append(wire, payload...)
	a.serial++
	a.pending[a.serial] = queued{peer, wire}
	return meta{"kind": payload[6], "ticket": a.serial, "length": len(wire), "to": peer}
}
func (a *actor) take(ticket uint64) queued {
	q, ok := a.pending[ticket]
	demand(ok && a.links[q.peer] != nil, denied)
	delete(a.pending, ticket)
	return q
}
func (a *actor) drop(peer int) {
	demand(a.n <= 2 && peer == 3 && a.links[peer] != nil, "carrier")
	delete(a.view.sessions, a.links[peer].id)
	delete(a.view.floors, a.links[peer].id)
	delete(a.links, peer)
	delete(a.routes, peer)
	for k, q := range a.pending {
		if q.peer == peer {
			delete(a.pending, k)
		}
	}
}

func (a *actor) control(peer int, kind byte, label string, body []byte) meta {
	h := a.header(kind, 44+len(body)+64)
	sig := ed25519.Sign(a.key, input(label, h, body))
	return a.queue(peer, append(append(h, body...), sig...))
}
func (a *actor) hello(peer int) meta {
	return a.helloOn(peer, a.links[peer])
}

func (a *actor) helloOn(peer int, l *sessionLink) meta {
	demand(l != nil && l.hello == nil && l.id == (id{}), auth)
	b := addID(add64(addNode(nil, a.n), 1), randomID())
	b = append(b, a.view.test.C.bytes()...)
	b = append(b, role(a.n), 0)
	b = append(b, mac(a.n)...)
	l.hello, l.since = b, a.ms
	return a.control(peer, 1, "hello", b)
}

func (a *actor) hand(peer int, f *frame) any {
	return a.handOn(peer, f, a.links[peer], a.now()+200)
}

// STACK uses relative expiry. The ROUTE queue fixes one absolute deadline.
func (a *actor) handOn(peer int, f *frame, l *sessionLink, expiry uint64) any {
	b := f.b
	demand(l.id == (id{}), auth)
	if f.kind == 1 {
		demand(l.hello == nil && id(b) == nft(uint64(peer)), auth)
		demand(expiry > a.now() && expiry-a.now() <= 300, "EXPIRED")
		l.hello, l.since = b, a.ms
		t := addNode(addNode(nil, peer), a.n)
		t = add64(add64(t, 1), 1)
		t = append(t, b[40:72]...)
		t = addID(t, randomID())
		t = append(t, mac(peer)...)
		t = append(t, mac(a.n)...)
		t = append(t, f.checkpoint...)
		t = append(t, role(peer), role(a.n), 0, 0)
		t = add64(t, expiry)
		sid := sha256.Sum256(input("session", a.trust.Profile[:], t))
		l.challenge = addID(t, sid)
		return a.control(peer, 2, "challenge", l.challenge)
	}
	demand(l.hello != nil && a.ms-l.since <= 5000, auth)
	if f.kind == 2 {
		demand(l.challenge == nil && id(b[32:]) == nft(uint64(peer)), auth)
	} else {
		demand(l.challenge != nil && id(b) == nft(uint64(peer)), auth)
	}
	_, used := a.view.sessions[f.session]
	demand(!used && !zero(f.session[:]), auth)
	l.id = f.session
	l.hello, l.challenge = nil, nil
	a.view.sessions[l.id] = session{ID: hx(l.id[:]), Transcript: hx(b[:248]), Expiry: f.expires}
	if f.kind == 2 {
		return a.control(peer, 3, "confirm", b[:280])
	}
	return nil
}

func (a *actor) sequence(peer int) []byte {
	l := a.links[peer]
	demand(l != nil && l.id != (id{}) && l.sent < ^uint64(0), auth)
	s, ok := a.view.sessions[l.id]
	demand(ok && s.Expiry >= a.now() && a.view.neighbors(a.view.local, nft(uint64(peer))), denied)
	l.sent++
	return add64(addID(nil, l.id), l.sent)
}

func (a *actor) announce(peer int, origin *frame) meta {
	b := a.sequence(peer)
	b = append(b, a.view.test.C.bytes()...)
	count := 1
	if origin == nil {
		demand(a.n <= 2 && peer >= 3, denied)
		b = addID(b, randomID())
		b = add64(add64(b, a.now()), a.now()+30)
	} else {
		demand(a.n >= 3 && len(origin.path) == 1 && origin.path[0] == nft(uint64(3-peer)), denied)
		b = append(b, origin.b[120:168]...)
		count = 2
	}
	b = append(b, byte(count), 0, 0, 0)
	b = add64(addNode(b, a.n), 1)
	if origin != nil {
		b = append(b, origin.b[172:212]...)
		b = add64(addID(b, ruleKey(a.n, 3-peer)), 1)
	}
	sig := ed25519.Sign(a.key, input("route-node", a.trust.Profile[:], b[40:169], b[172:]))
	b = append(b, sig...)
	if origin != nil {
		b = append(b, origin.b[212:276]...)
	}
	return a.control(peer, 4, "route-link", b)
}

func (a *actor) advertise(peer int, f *frame) any {
	if a.n >= 3 {
		return a.announce(3-peer, f)
	}
	demand(len(f.path) == 2 && f.path[1] == nft(uint64(3-a.n)), routeError)
	a.routes[peer] = routeEntry{f, a.ms + 5000}
	return nil
}

// Fixed topology. Both edges on the path through 3 cost one each,
// both edges through 4 cost two. Recheck the entire path at selection.
func (a *actor) choose(kind byte, size int) int {
	src, dst := a.n, 3-a.n
	for _, via := range []int{3, 4} {
		adv, ok := a.routes[via]
		l := a.links[via]
		if !ok || l == nil || a.ms > adv.until || a.now() > adv.raw.expires || adv.raw.session != l.id {
			continue
		}
		s, ok := a.view.sessions[l.id]
		if !ok || s.Expiry < a.now() || !a.view.neighbors(a.view.local, nft(uint64(via))) {
			continue
		}
		policy := a.view.policies[ruleKey(src, dst)]
		p := policy.original
		if p.Status != 1 || !samePolicy(p, policy.current) || p.Limit < 2 || p.Mask&(1<<(kind-5)) == 0 || uint64(size) > p.Max {
			continue
		}
		if a.view.allowed(a.view.edges[ruleKey(src, via)], a.view.local, nft(uint64(via))) &&
			a.view.allowed(a.view.edges[ruleKey(via, dst)], nft(uint64(via)), nft(uint64(dst))) {
			return via
		}
	}
	panic(labFailure("NO_AUTHORIZED_ROUTE"))
}
