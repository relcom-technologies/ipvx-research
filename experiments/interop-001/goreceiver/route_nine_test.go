package main

import (
	"encoding/json"
	"os"
	"testing"
)

// The oracle operates on symbolic, already authenticated local events.
// The configured port list is also the storage bound.
func TestRouteNineCurrentAttempt(t *testing.T) {
	type step struct {
		Op, Port, Reply, Binding string
		OK                       bool
	}
	var suite struct {
		Schema string
		Ports  []string
		Cases  []struct {
			Name  string
			Steps []step
		}
	}
	raw, err := os.ReadFile("../../route-009/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	if suite.Schema != "ROUTE-009/attempts/1" || len(suite.Ports) == 0 || len(suite.Cases) == 0 {
		t.Fatal("invalid current-attempt suite")
	}
	type pending struct{ reply, binding string }
	for _, c := range suite.Cases {
		t.Run(c.Name, func(t *testing.T) {
			slots := make([]*pending, len(suite.Ports))
			for i, s := range c.Steps {
				accepted := false
				for port, name := range suite.Ports {
					if name != s.Port {
						continue
					}
					want := pending{s.Reply, s.Binding}
					switch s.Op {
					case "start":
						slots[port] = &want
						accepted = true
					case "check", "complete":
						accepted = slots[port] != nil && *slots[port] == want
						if accepted && s.Op == "complete" {
							slots[port] = nil
						}
					default:
						t.Fatalf("unknown operation %q", s.Op)
					}
					break
				}
				if accepted != s.OK {
					t.Fatalf("step %d: %+v, accepted=%t", i, s, accepted)
				}
			}
		})
	}
}
