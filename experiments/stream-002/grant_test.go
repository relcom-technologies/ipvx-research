package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLeaseLimits(t *testing.T) {
	for _, v := range []struct {
		prev, now, next uint64
		ok              bool
	}{
		{0, 0, 4500000, true},
		{0, 1, 1, false},
		{0, 100, 4500101, false},
		{4500000, 2200000, 4500000, false},
		{4500000, 2200000, 4499999, false},
		{4500000, 4499999, 6000000, true},
		{4500000, 4500000, 6000000, false},
		{4500000, 4500001, 6000000, false},
		{0, 185500000, 190000000, true},
		{0, 185500001, 190000001, false},
	} {
		if got := grantAllowed(v.prev, v.now, v.next); got != v.ok {
			t.Errorf("grant %+v got %v", v, got)
		}
	}
}

func TestSenderDeadlines(t *testing.T) {
	const start = 3_120_456
	for _, v := range []struct {
		final             bool
		initial, recovery uint64
	}{
		{false, start + 1_000_000, start + 2_000_000},
		{true, start + 5_000_000, start + 7_000_000},
	} {
		due, recovery := ackDeadlines(start, v.final)
		if due != v.initial || recovery != v.recovery {
			t.Fatalf("final=%t: deadlines %d, %d", v.final, due, recovery)
		}
		for _, limit := range []uint64{due, recovery} {
			for _, until := range []uint64{limit - 50, limit, limit + 50} {
				last := min(limit, until) - 1
				if !senderAllowed(last, limit, until) || senderAllowed(last+1, limit, until) ||
					senderAllowed(last+2, limit, until) {
					t.Errorf("final=%t: deadline %d, grant %d, last valid %d", v.final, limit, until, last)
				}
			}
		}
		// A delayed switch consumes part of the retry window. Even a
		// renewed alternate grant cannot extend the original deadline.
		until := recovery + 500_000
		if !senderAllowed(due+100_000, recovery, until) || senderAllowed(v.recovery, recovery, until) {
			t.Errorf("final=%t: retry window moved", v.final)
		}
	}
}

// Replay the grant times the controller recorded. Separately model queue
// delay at each worker with the same grant delivered on either side of expiry.
func TestLeaseSchedule(t *testing.T) {
	files, err := filepath.Glob("../stream-003/evidence/*/control.json")
	if err != nil || len(files) != 12 {
		t.Fatalf("expected 12 control logs, got %d (%v)", len(files), err)
	}
	var grants, extensions, wrong int
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var log struct {
			Renewals []struct {
				Index int
				Start uint64 `json:"start_us"`
				End   uint64 `json:"end_us"`
			}
		}
		if err := json.Unmarshal(raw, &log); err != nil {
			t.Fatal(err)
		}
		var prior [2]uint64
		for _, g := range log.Renewals {
			prev := prior[g.Index]
			next := g.Start + 4500000
			if !grantAllowed(prev, g.End, next) {
				t.Fatal(name, g)
			}
			if prev != 0 {
				extensions++
				for _, now := range []uint64{prev - 1, prev, prev + 1} {
					if grantAllowed(prev, now, next) != (now < prev) {
						wrong++
					}
				}
			}
			grants++
			prior[g.Index] = next
		}
	}
	if grants != 107 || extensions != 83 || wrong != 0 {
		t.Errorf("grants=%d renewals=%d wrong boundaries=%d", grants, extensions, wrong)
	}
}
