//go:build stacklab

// Reconstruct from the actual READY and data taps before livePhase checks
// the signed BCP handshakes, routes, packets, replay floors and withdrawal.
package main

import (
	"bytes"
	"crypto/ed25519"
	"strconv"
	"strings"
	"testing"
)

type linkDecision struct {
	Outcome           string
	Start, At, Before int
}

func TestEthernetNegotiated(t *testing.T) {
	reviewMatrix(t, "COMPACT-004", "IPVX_READY_CAPTURES")
}

func checkNegotiation(t *testing.T, r liveReport, profile []byte, keys [4][2][32]byte, data, control []observation, split int) {
	t.Helper()
	if len(r.Support) != 4 || strings.Trim(r.Support, "01") != "" || r.Early ||
		!(r.Injection == "none" || r.Support == "1111" && (r.Injection == "alter" || r.Injection == "ignore")) ||
		len(control) > 12 || r.ReadyOctets != 146*len(control) {
		t.Fatal("scope")
	}
	upgraded := func(n int) bool { return r.Support[n-1] == '1' }
	records := map[id][]byte{}
	for _, o := range control {
		b := o.raw
		if len(b) != 146 || u16(b[12:]) != 0x88b6 || string(b[14:18]) != "IXA1" || o.us < r.Activation/1000 {
			t.Fatal("control envelope")
		}
		tag := id(b[18:])
		if records[tag] != nil {
			t.Fatal("duplicate READY")
		}
		records[tag] = b
	}

	type direction struct {
		tag     id
		prefix  []byte
		compact []bool
	}
	groups := map[lane]*direction{}
	restoreCapture(t, r, profile, data, split, func(i int, link lane, tag id, raw []byte, short bool) {
		phase := 0
		if i >= split {
			phase = 2
		} else if link[0] == 4 || link[1] == 4 {
			phase = 1
		}
		via := 3
		if phase > 0 {
			via = 4
		}
		path := [5]int{int(r.Source), via, 3 - int(r.Source), via, int(r.Source)}
		j := 0
		for j < 4 && link != (lane{path[j], path[j+1]}) {
			j++
		}
		if j == 4 {
			t.Fatal("not on active path")
		}
		key := lane{phase, j}
		d := groups[key]
		if d == nil {
			if short {
				t.Fatal("missing seed")
			}
			d = &direction{tag: tag, prefix: readyBody(tag, raw)}
			groups[key] = d
		}
		if d.tag != tag {
			t.Fatal("changed context")
		}
		d.compact = append(d.compact, short)
	})
	for phase, via := range []int{3, 4, 4} {
		path := [5]int{int(r.Source), via, 3 - int(r.Source), via, int(r.Source)}
		available := phase != 1
		var prev []bool
		for j := range 4 {
			a, b := path[j], path[j+1]
			d := groups[lane{phase, j}]
			if d == nil || prev != nil && len(d.compact) > len(prev) {
				t.Fatal("missing direction")
			}
			proof := records[d.tag]
			if upgraded(b) {
				if proof == nil || !bytes.Equal(proof[:6], mac(a)) || !bytes.Equal(proof[6:12], mac(b)) ||
					!bytes.Equal(proof[14:82], d.prefix) {
					t.Fatal("seed binding")
				}
				sig := bytes.Clone(proof[82:])
				signed := readyInput(d.prefix)
				if r.Injection == "alter" && b >= 3 {
					if ed25519.Verify(keys[b-1][0][:], signed, sig) {
						t.Fatal("fault absent")
					}
					sig[63] ^= 1
				}
				if !ed25519.Verify(keys[b-1][0][:], signed, sig) {
					t.Fatal("invalid READY")
				}
				delete(records, d.tag)
			} else if proof != nil {
				t.Fatal("baseline receiver emitted READY")
			}
			entry, ok := r.Actors[strconv.Itoa(a)].Readiness[hx(d.tag[:])]
			if ok != upgraded(a) {
				t.Fatal("sender status")
			}
			state := "waiting"
			if upgraded(a) && upgraded(b) {
				state = "accepted"
				if r.Injection == "ignore" && j == 0 {
					state = "ignored"
				}
				if r.Injection == "alter" && b >= 3 {
					state = "rejected"
				}
				if entry.Start < 0 || entry.At < entry.Start || entry.At-entry.Start >= 1000 ||
					entry.Before <= 0 || entry.Before >= len(d.compact) {
					t.Fatal("READY deadline or offset")
				}
			}
			if ok && entry.Outcome != state {
				t.Fatal("activation mismatch")
			}
			available = available && state == "accepted"
			used := false
			for n, short := range d.compact {
				expect := available && n >= entry.Before && (prev == nil || prev[n])
				if short != expect {
					t.Fatal("wrong encoding", phase, j, n)
				}
				used = used || short
			}
			if used != available {
				t.Fatal("unused direction")
			}
			prev = d.compact
		}
	}
	if len(records) != 0 {
		t.Fatal("extra READY")
	}
}
