package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"testing"
)

// Use a private pipe in place of a network port. No denied submission
// may write even a partial frame or advance the port sequence.
func TestSenderWriteGuard(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	a := &actor{}
	a.Origin = mono()
	l := &lane{}
	p := Port{FD: int(w.Fd()), index: 1, out: Link{From: 1, To: 3}}
	p.sent.h = sha256.New()
	raw := make([]byte, wireMin)
	header := wireEthernet(1, 3)
	copy(raw, header[:])
	const future = 30_000_000
	write := func(due, until uint64) {
		l.until.Store(until)
		if err := p.sendChecked(raw, func() { a.checkSender(l, due) }); err != nil {
			t.Fatal(err)
		}
	}
	for _, limits := range [][2]uint64{{0, future}, {future, 0}} {
		func() {
			defer func() {
				if got := recover(); got != "sender deadline, expiry or stop" {
					t.Fatalf("unexpected guard outcome %v", got)
				}
			}()
			write(limits[0], limits[1])
		}()
	}
	write(future, future)
	if p.tx != 1 || p.sent.octets != wireMin {
		t.Fatal("only the valid write may count")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(r); err != nil || !bytes.Equal(data, raw) {
		t.Fatalf("expected one frame, got %d bytes (%v)", len(data), err)
	}
}

// Exercise the same renewal entry used by each Linux worker. Start well
// beyond an expired primary and keep the other lane independently usable.
func TestLeaseWorker(t *testing.T) {
	a := &actor{}
	a.Origin = mono() - 2000000
	a.links = [2]*lane{{ID: 0}, {ID: 1}}
	a.links[0].until.Store(1000000)
	a.renew(renewal{ID: 1, Until: 5000000})
	a.renew(renewal{ID: 1, Until: 5500000})
	a.check(a.links[1])
	defer func() {
		if recovery := recover(); recovery != "invalid grant" {
			t.Fatalf("late renewal was not rejected by worker: %v", recovery)
		}
		if a.links[0].until.Load() != 1000000 || a.links[1].until.Load() != 5500000 {
			t.Fatal("late renewal changed a deadline")
		}
	}()
	a.renew(renewal{ID: 0, Until: 6000000})
}
