//go:build stacklab

package main

import (
	"encoding/json"
	"os"
	"testing"
)

type clockExample struct {
	Name, Start string
	Steps       []struct {
		MS, Due       uint64
		Event, Result string
	}
}

// Feed a freshly signed route through the actual relay on each event.
// This exercises the collecting endpoint without assuming a second
// sender or depending on scheduling jitter to synthesize delayed returns.
func TestEthernetTimerExamples(t *testing.T) {
	b, err := os.ReadFile("../../stack-009/timer-cases.json")
	var cases []clockExample
	if err != nil || json.Unmarshal(b, &cases) != nil || len(cases) != 12 {
		t.Fatal("timer examples", err)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			a := ready(t)
			a[1].start(8193)
			var out []queued
			l := activate(a[1], 8193, nil, func(q queued) { out = append(out, q) }, nil)
			l.enableWindowLoss()
			l.enableTimed()
			// Preactivation clocks stop at 4 s. All four clocks in the
			// exercise must be running on the post-activation timeline.
			for _, id := range []int{2, 3, 4} {
				other := activate(a[id], 8193, nil, nil, nil)
				other.enableWindowLoss()
				other.enableTimed()
			}
			if c.Start == "idle" {
				l.stream.base, l.stream.window = 8*chunk, 4
				l.tick()
			} else if c.Start != "empty" {
				t.Fatal("unknown initial state")
			}
			for i, step := range c.Steps {
				for _, n := range a {
					n.advance(step.MS)
				}
				out = nil
				pending := len(l.stream.sent) != 0
				event := l.tick
				if step.Event != "poll" {
					via := map[string]int{"R": 3, "S": 4}[step.Event]
					if via == 0 {
						t.Fatal("unknown event")
					}
					f := a[2].take(a[2].announce(via, nil)["ticket"].(uint64))
					m := a[via].receive(2, f.raw)["out"].(meta)
					q := a[via].take(m["ticket"].(uint64))
					event = func() { l.control(via, q.raw, 4) }
				}
				got := "STOP"
				if step.Result == "STOP" {
					code := "EXPIRED"
					if (step.Event == "R" && l.seen[3]) || (step.Event == "S" && l.seen[4]) {
						code = routeError
					} else if step.Event == "poll" && !l.timed.waiting && len(l.seen) > 0 {
						code = invalid
					}
					rejectLab(t, code, event)
					if i != len(c.Steps)-1 || len(out) > 0 {
						t.Fatal("nonterminal rejection or output")
					}
				} else {
					event()
					switch len(out) {
					case 0:
						switch {
						case l.timed.waiting:
							got = "PENDING"
						case step.Event == "poll":
							got = "WAIT"
						case len(l.seen) > 0:
							got = "PARTIAL"
						default:
							got = "RESET"
						}
					case 2:
						if out[0].raw[20] != 4 || out[1].raw[20] != 4 || out[0].peer != 3 || out[1].peer != 4 {
							t.Fatal("announcement pair")
						}
						got = "ROUTES"
					case 1, 4:
						for _, q := range out {
							if q.raw[20] != 5 {
								t.Fatal("expected data")
							}
						}
						got = "DATA"
						if len(out) == 4 {
							got = "RESUME"
						} else if pending {
							got = "RETRY"
						}
					default:
						t.Fatal("unexpected output")
					}
				}
				if got != step.Result || step.Due != l.timed.due {
					t.Fatalf("step %d: %s due %d, want %+v", i, got, l.timed.due, step)
				}
			}
		})
	}
}
