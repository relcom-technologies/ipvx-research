package main

import "testing"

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
