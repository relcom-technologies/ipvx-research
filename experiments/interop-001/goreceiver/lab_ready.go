//go:build stacklab

// Shared COMPACT-003 proof and COMPACT-004 single-actor link state.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
)

func readyBody(tag id, raw []byte) []byte {
	return addID(addID([]byte("IXA1"), tag), sha256.Sum256(raw))
}

func readyInput(b []byte) []byte {
	return append([]byte("IPvX/COMPACT-003/ready\x00"), b...)
}

type pendingSeed struct {
	body    []byte
	started uint64
	checks  int
	enabled bool
}

func (s *pendingSeed) accept(record, key []byte, ms uint64) bool {
	if s == nil || ms < s.started || ms-s.started >= 1000 || s.enabled ||
		s.checks >= 3 || len(record) != 132 || !bytes.Equal(record[:68], s.body) {
		return false
	}
	s.checks++
	s.enabled = ed25519.Verify(key, readyInput(s.body), record[68:])
	return s.enabled
}

type seedStatus struct {
	seed pendingSeed
	sent int
	log  meta
}

// Callbacks can access only this actor's bound control descriptor for a peer.
// The actor never receives the supervisor's list of upgraded peers.
type readyWire struct {
	fault          string
	write          func(int, []byte)
	poll           func(int) []byte
	tx             map[portKey]*seedStatus
	rx             map[portKey]compactContext
	history        map[string]meta
	full           bool
	sent, received int
}

func (l *liveLoop) enableReady(fault string, write func(int, []byte), poll func(int) []byte) {
	demand(l.loss != nil && l.codec == nil && l.ready == nil && l.ms == 0, invalid)
	demand(fault == "none" || fault == "ignore" && l.source == l.n || fault == "alter" && l.n >= 3, invalid)
	r := &readyWire{fault: fault, write: write, poll: poll, history: map[string]meta{}}
	r.clear()
	l.ready = r
	l.events["readiness"] = r.history
}

func (r *readyWire) clear() {
	r.tx = map[portKey]*seedStatus{}
	r.rx = map[portKey]compactContext{}
	r.full = false
}

func (r *readyWire) discard(peer int) {
	for k := range r.tx {
		if k.peer == peer {
			delete(r.tx, k)
		}
	}
	for k := range r.rx {
		if k.peer == peer {
			delete(r.rx, k)
		}
	}
}

func (l *liveLoop) encodeNegotiated(q queued, retry bool) []byte {
	r := l.ready
	f, code := decode(q.raw, l.view.profile)
	success(code)
	demand((f.kind == 5 || f.kind == 6) && l.links[q.peer].id == f.session, auth)
	c := contextFor(f)
	k := portKey{q.peer, c.key}
	state := r.tx[k]
	if state == nil {
		if len(r.tx) >= 64 {
			return q.raw
		}
		now := uint64(l.elapsed() / 1000)
		entry := meta{"start": now, "outcome": "waiting"}
		r.history[hx(c.key[:])] = entry
		r.tx[k] = &seedStatus{seed: pendingSeed{body: readyBody(c.key, q.raw), started: now}, sent: 1, log: entry}
		return q.raw
	}
	s := &state.seed
	if !s.enabled && state.log["outcome"] != "ignored" {
		if record := r.poll(q.peer); len(record) == 132 && bytes.Equal(record[:68], s.body) {
			now := uint64(l.elapsed() / 1000)
			status := "rejected"
			if r.fault == "ignore" {
				status = "ignored"
			} else if s.accept(record, unhex(l.node(q.peer).Signing), now) {
				status = "accepted"
			}
			state.log["outcome"], state.log["before"], state.log["at"] = status, state.sent, now
		}
	}
	state.sent++
	if !s.enabled || retry || l.n != l.source && r.full {
		return q.raw
	}
	// The entire fixture has a 60-second lifetime, below the 300-second
	// context limit. Session and forwarding checks apply to every frame.
	r.sent++
	return append(bytes.Clone(q.raw[:14]), c.pack(f)...)
}

func (l *liveLoop) decodeNegotiated(peer int, raw []byte) []byte {
	r := l.ready
	demand(len(raw) >= 18 && len(raw) <= 1514, malformed)
	r.full = string(raw[14:18]) != "IXC1"
	if r.full {
		return raw
	}
	demand(len(raw) >= 346, malformed)
	c, ok := r.rx[portKey{peer, id(raw[18:])}]
	demand(ok && l.links[peer].id == c.session, unavailable)
	r.received++
	return append(bytes.Clone(raw[:14]), c.expand(raw[14:])...)
}

// Called only after normal admission. No compact record can seed a port.
func (l *liveLoop) confirmFull(peer int, raw []byte, f *frame) {
	r := l.ready
	c := contextFor(f)
	k := portKey{peer, c.key}
	if _, ok := r.rx[k]; ok || len(r.rx) >= 64 {
		return
	}
	r.rx[k] = c
	body := readyBody(c.key, raw)
	record := append(body, ed25519.Sign(l.key, readyInput(body))...)
	if r.fault == "alter" {
		record[len(record)-1] ^= 1
	}
	r.write(peer, record)
}
