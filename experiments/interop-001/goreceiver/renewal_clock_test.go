//go:build stacklab

package main

import "testing"

// ready provides a synthetic registry, established sessions and a verified
// ROUTE. Each case models a different cache insertion time for that route.
// No new wire receive, signature check or periodic renewal runs in the sweep.
func TestEthernetRouteRenewalMilliseconds(t *testing.T) {
	base := ready(t)[1]
	base.start(8193)
	route := base.routes[3].raw
	for start := uint64(4000); start < 5000; start++ {
		// Isolate each clock and route cache. Session and policy maps are read-only.
		a, view := *base, *base.view
		a.view = &view
		a.routes = make(map[int]routeEntry)
		activate(&a, 8193, nil, nil, nil)
		a.advance(start)
		a.advertise(3, route)
		for _, age := range []uint64{4999, 5000} {
			a.advance(start + age)
			if via := a.choose(5, 216); via != 3 {
				t.Fatalf("start %d ms age %d ms chose relay %d", start, age, via)
			}
		}
		a.advance(start + 5001)
		rejectLab(t, "NO_AUTHORIZED_ROUTE", func() { a.choose(5, 216) })
	}
}
