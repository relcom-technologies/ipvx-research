package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
)

func (s *state) signature(n id, sig, msg []byte) string {
	keys, ok := s.nodes[n]
	if !ok {
		return unavailable
	}
	key := unhex(keys.original.Signing)
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, msg, sig) {
		return auth
	}
	return ""
}

// Authenticate the signed handshake and link addresses. Stored-attempt
// correlation and policy still have to succeed before session admission.
func (s *state) authenticateHandshake(f *frame) string {
	b := f.b
	if f.kind == 1 {
		if !bytes.Equal(f.dstMAC, []byte{255, 255, 255, 255, 255, 255}) || !bytes.Equal(f.srcMAC, b[154:160]) {
			return auth
		}
		return s.signature(id(b), b[160:], f.linkInput("hello"))
	}
	initiator, responder := id(b), id(b[32:])
	iMAC, rMAC := b[144:150], b[150:156]
	from, to, signer, receiver, label := rMAC, iMAC, responder, initiator, "challenge"
	if f.kind == 3 {
		from, to, signer, receiver, label = iMAC, rMAC, initiator, responder, "confirm"
	}
	if receiver != s.local || signer == receiver || bytes.Equal(from, to) ||
		!bytes.Equal(f.srcMAC, from) || !bytes.Equal(f.dstMAC, to) || !bytes.Equal(to, unhex(s.nodes[s.local].original.MAC)) ||
		sha256.Sum256(input("session", s.profile, b[:248])) != f.session {
		return auth
	}
	return s.signature(signer, b[280:], f.linkInput(label))
}

func (s *state) handshake(f *frame) string {
	if code := s.authenticateHandshake(f); code != "" || f.kind == 1 {
		return code
	}
	b := f.b
	initiator, iMAC := id(b), b[144:150]
	h := s.hello
	if len(h) < 160 || initiator != id(h) || u64(b[64:]) != u64(h[32:]) || id(b[80:]) != id(h[40:]) ||
		!bytes.Equal(h[72:152], f.checkpoint) || h[152] != b[236] || !bytes.Equal(h[154:160], iMAC) {
		return auth
	}
	if f.kind == 3 && (len(s.challenge) < 248 || id(s.challenge[32:]) != s.local || !bytes.Equal(b[:248], s.challenge[:248])) {
		return auth
	}
	return ""
}

// The standalone fixture has one incoming frame. STACK-005 also commits
// the sequence after link authentication and immutable binding.
func (s *state) envelope(f *frame) (uint64, uint64, uint64, string) {
	if f.kind == 4 {
		for _, n := range f.path {
			if n == s.local {
				return 0, 0, 0, routeError
			}
		}
	} else if id(f.hop[112:]) != s.local {
		return 0, 0, 0, routeError
	}
	session, ok := s.sessions[f.session]
	if !ok {
		return 0, 0, 0, auth
	}
	t := unhex(session.Transcript)
	a, b := id(t), id(t[32:])
	from, to := t[144:150], t[150:156]
	start, end := u64(t[64:]), u64(t[72:])
	if a == s.local {
		a, b = b, a
		from, to = to, from
		start, end = end, start
	}
	if a != f.sender || b != s.local || !bytes.Equal(f.srcMAC, from) ||
		!bytes.Equal(f.dstMAC, to) || !bytes.Equal(to, unhex(s.nodes[s.local].original.MAC)) {
		return 0, 0, 0, auth
	}
	if f.seq <= max(s.test.Floor, s.floors[f.session]) {
		return 0, 0, 0, "SESSION_REPLAY"
	}
	label := "hop"
	if f.kind == 4 {
		label = "route-link"
	}
	if code := s.signature(a, f.b[len(f.b)-64:], f.linkInput(label)); code != "" {
		return 0, 0, 0, code
	}
	if f.kind >= 5 && !f.bound() {
		return 0, 0, 0, auth
	}
	if s.floors != nil {
		s.floors[f.session] = f.seq
	}
	if f.kind == 4 {
		sigs := f.b[len(f.b)-64*(len(f.path)+1):]
		for i, node := range f.path {
			if code := s.signature(node, sigs[i*64:(i+1)*64], f.suffix(i)); code != "" {
				return 0, 0, 0, code
			}
		}
	} else {
		i := len(f.immutable) - 64
		if code := s.signature(f.path[0], f.immutable[i:], input("packet", f.header, f.immutable[:i])); code != "" {
			return 0, 0, 0, code
		}
		if sha256.Sum256(f.ciphertext) != id(f.b[len(f.info)+32:]) {
			return 0, 0, 0, invalid
		}
	}
	return start, end, session.Expiry, ""
}

func ahead(then, now uint64) bool { return then > now && then-now > 5 }

func (s *state) valid(f *frame, expiry uint64) string {
	t := s.test
	if !t.Trusted {
		return "TIME_UNTRUSTED"
	}
	if f.kind == 2 || f.kind == 3 {
		if f.expires <= t.Now || f.expires-t.Now > 300 {
			return "EXPIRED"
		}
	} else if f.kind >= 4 {
		life := uint64(60)
		if f.kind == 4 {
			life = 30
		}
		if f.expires <= f.issued || f.expires-f.issued > life || ahead(f.issued, t.Now) || t.Now > f.expires || t.Now > expiry {
			return "EXPIRED"
		}
	}
	if !t.Authenticated || !t.Chain || !t.Consensus || !t.Execution || !t.Match || !t.Available {
		return unavailable
	}
	if t.Tag != "finalized" || t.Optimistic {
		return "FINALITY_REQUIRED"
	}
	if t.Conflict {
		return "STATE_CONFLICT"
	}
	if !bytes.Equal(t.C.bytes(), f.checkpoint) {
		return unavailable
	}
	if t.C.Number > t.L.Number || (t.C.Number == t.L.Number && t.C != *t.L) {
		return "STATE_CONFLICT"
	}
	// The fixed input asserts ancestry when L is newer. No chain access.
	for _, point := range []checkpoint{t.C, *t.L} {
		if t.Now > point.Timestamp && t.Now-point.Timestamp > 1800 {
			return "STATE_STALE"
		}
		if ahead(point.Timestamp, t.Now) {
			return "TIME_UNTRUSTED"
		}
	}
	for _, p := range s.nodes {
		for _, n := range []node{p.original, p.current} {
			if n.Status > 2 || (n.Status == 1 && (n.Roles == 0 || n.Roles > 3 || n.Epoch == 0 || zero(unhex(n.Owner)) ||
				zero(unhex(n.Signing)) || zero(unhex(n.Encryption)))) {
				return unavailable
			}
		}
	}
	for _, e := range s.edges {
		if e.original.Status > 2 || e.current.Status > 2 {
			return unavailable
		}
	}
	for _, p := range s.policies {
		if p.original.Status > 2 || p.current.Status > 2 {
			return unavailable
		}
	}
	return ""
}
