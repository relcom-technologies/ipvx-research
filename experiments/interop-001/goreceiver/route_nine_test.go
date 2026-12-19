package main

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	"github.com/relcom-technologies/ipvx-research/experiments/interop-001/goreceiver/routeattempt"
)

// The same slot as the mixed routers operates on symbolic, already authenticated local events.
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
	kinds := map[string]byte{"challenge": routeattempt.Challenge, "confirm": routeattempt.Confirm}
	for _, c := range suite.Cases {
		t.Run(c.Name, func(t *testing.T) {
			slots := make([]routeattempt.Slot, len(suite.Ports))
			for i, s := range c.Steps {
				accepted := false
				for port, name := range suite.Ports {
					if name != s.Port {
						continue
					}
					reply := kinds[s.Reply]
					binding := sha256.Sum256([]byte(s.Binding))
					switch s.Op {
					case "start":
						accepted = slots[port].Start(reply, binding)
					case "check":
						accepted = slots[port].Matches(reply, binding)
					case "complete":
						accepted = slots[port].Complete(reply, binding)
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
