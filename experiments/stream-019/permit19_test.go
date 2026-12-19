package main

import (
	"crypto/sha256"
	"testing"
)

func fresh19(t *testing.T) *permit19 {
	t.Helper()
	p, err := newPermit19([32]byte{0: 1, 31: 2})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func accept19(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func stopped19(t *testing.T, p *permit19, err error, reason byte) {
	t.Helper()
	if err == nil || p.reason() != reason || p.local != (gate{stopped: true}) {
		t.Fatalf("got %v, reason %d, want terminal refusal %d", err, p.reason(), reason)
	}
	count := p.extensions()
	if p.advance(189_000_000) == nil || p.stage([]byte{1}) == nil || p.emit([]byte{1}, 0) == nil ||
		p.reason() != reason || p.extensions() != count {
		t.Fatal("later operation changed the terminal decision")
	}
}

func TestOpening19(t *testing.T) {
	if p, err := newPermit19([32]byte{}); p != nil || err == nil {
		t.Fatal("zero scope")
	}
	p := fresh19(t)
	if p.extensions() != 0 || p.reason() != 0 || p.local.expiry != 4_500_000 ||
		p.local.origin != 0 || p.local.c != p.local.l || p.local.firstOffset != int64(p.local.c)*second {
		t.Fatal("initial age, header or grant")
	}
	frame := []byte{0, 1, 2, 3, 255}
	accept19(t, p.stage(frame))
	if p.local.pending != sha256.Sum256(frame) {
		t.Fatal("HOLD must keep the digest of all frame bytes")
	}
	accept19(t, p.emit(append([]byte(nil), frame...), 0))
	if p.local.pending != ([32]byte{}) {
		t.Fatal("RELEASE must consume the token")
	}
	accept19(t, p.stage(frame))
	accept19(t, p.emit(frame, 0))
	stopped19(t, p, p.emit(frame, 0), 9)
}

func TestScheduledRenewals19(t *testing.T) {
	p := fresh19(t)
	frame := []byte{9, 8, 7}
	accept19(t, p.stage(frame))
	for _, step := range []struct{ at, count, expiry uint64 }{
		{0, 0, 4_500_000},
		{2_999_999, 0, 4_500_000},
		{3_000_000, 1, 7_500_000},
		{3_000_000, 1, 7_500_000},
		{4_500_000, 1, 7_500_000},
		{6_000_000, 2, 10_500_000},
		{185_999_999, 61, 187_500_000},
		{186_000_000, 62, 190_000_000},
		{189_000_000, 62, 190_000_000},
		{189_999_999, 62, 190_000_000},
	} {
		accept19(t, p.advance(step.at))
		if p.extensions() != step.count || p.local.expiry != step.expiry ||
			p.local.lastM != int64(step.at)*1000 || p.local.pending != sha256.Sum256(frame) {
			t.Fatalf("wrong grant, time or held token at %d us", step.at)
		}
	}
	accept19(t, p.emit(frame, 0))
	accept19(t, p.stage(frame))
	stopped19(t, p, p.advance(190_000_000), 6)
}

func TestExpiryAndRollback19(t *testing.T) {
	for _, us := range []uint64{190_000_000, 190_000_001, ^uint64(0)} {
		p := fresh19(t)
		stopped19(t, p, p.advance(us), 6)
		if p.extensions() != 62 {
			t.Fatalf("wrong extension count at expiry %d", us)
		}
	}
	p := fresh19(t)
	accept19(t, p.advance(3_100_000))
	accept19(t, p.stage([]byte{1}))
	stopped19(t, p, p.advance(3_099_999), 3)
}

func TestReleaseStatus19(t *testing.T) {
	frame := []byte{1}
	for _, test := range []struct{ status, code byte }{{1, 4}, {2, 5}, {3, 3}, {4, 1}, {255, 1}} {
		p := fresh19(t)
		accept19(t, p.advance(2_999_999))
		accept19(t, p.stage(frame))
		accept19(t, p.advance(3_000_000))
		stopped19(t, p, p.emit(frame, test.status), test.code)
		if p.extensions() != 1 {
			t.Fatal("wrong number of renewals before cancellation")
		}
	}
}

func TestQueueIsolation19(t *testing.T) {
	left, right := fresh19(t), fresh19(t)
	frame := []byte{1, 2, 3}
	accept19(t, left.stage(frame))
	stopped19(t, right, right.emit(frame, 0), 9)
	frame[2] ^= 1
	stopped19(t, left, left.emit(frame, 0), 9)

	p := fresh19(t)
	accept19(t, p.stage(frame))
	stopped19(t, p, p.stage(frame), 9)
}

func TestUnexpectedReply19(t *testing.T) {
	p := fresh19(t)
	frame := []byte{2, 4}
	accept19(t, p.stage(frame))
	// Simulate a reply that echoes the token but reports a different grant.
	p.local.expiry--
	stopped19(t, p, p.emit(frame, 0), 1)
}
