//go:build stacklab && (darwin || linux)

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type ninePortSummary struct {
	Done                             bool
	Frames, Events, Samples          int
	Mode, Trace, Readiness, Evidence string
	Nodes, Restored                  []int
}

// The participant owns its controller and workers. Only JSON lines cross
// the port. A fresh reviewer checks the files after all workers exit.
func TestRouteNinePublicPort(t *testing.T) {
	script := "../../route-009/router_port.py"
	if root := os.Getenv("IPVX_PORT_REVIEW"); root != "" {
		if !filepath.IsAbs(root) {
			t.Fatal("expected absolute reviewer directory")
		}
		script = filepath.Join(root, "router_port.py")
	}
	folder := t.TempDir()
	results := map[string]ninePortSummary{}
	for layout, nodes := range map[string][]int{"node7": {7}, "node13": {13}, "pair": {7, 13}} {
		for _, mode := range []string{"single", "passive", "cross", "answer", "both"} {
			t.Run(layout+"/"+mode, func(t *testing.T) {
				path := filepath.Join(folder, layout+"-"+mode+".json")
				write, read, finish := ninePortPeer(t, script, "run", mode, layout, path)
				var intro struct {
					Schema, Profile string
					Nodes           []int
				}
				read(&intro)
				if intro.Schema != "IPvX/ROUTE-009/port/1" || !slices.Equal(intro.Nodes, nodes) || intro.Profile != fiveHash([]byte(meshDomain+"profile")) {
					t.Fatal("wrong port or nodes")
				}
				routers := map[int]*nineProcess{}
				public := map[int][]string{}
				for _, n := range nodes {
					w := nineWiring{7, []int{4}, []int{13}}
					if n == 13 {
						w = nineWiring{13, []int{7}, []int{19}}
					}
					p := &nineProcess{w: w, dir: t.TempDir()}
					if err := os.Chmod(p.dir, 0700); err != nil {
						t.Fatal(err)
					}
					p.launch(t)
					routers[n], public[n] = p, p.registration()
				}
				write(public)
				var roster [][]string
				read(&roster)
				if len(roster) != 42 {
					t.Fatal("roster length")
				}
				var live ninePortSummary
				for {
					var raw json.RawMessage
					read(&raw)
					var e nineEvent
					if err := json.Unmarshal(raw, &e); err != nil {
						t.Fatal(err)
					}
					if e.Done {
						if err := json.Unmarshal(raw, &live); err != nil {
							t.Fatal(err)
						}
						break
					}
					p := routers[e.Node]
					if p == nil {
						t.Fatal("unassigned router")
					}
					write(p.handle(t, e, roster))
				}
				finish()
				restored := []int{}
				for _, n := range nodes {
					p := routers[n]
					p.finish(t)
					if p.oldPID != 0 {
						restored = append(restored, n)
					}
				}
				if live.Mode != mode || !slices.Equal(live.Nodes, nodes) || !slices.Equal(live.Restored, restored) ||
					live.Samples <= 0 || len(live.Readiness) != 64 || len(live.Evidence) != 64 || !live.Done {
					t.Fatal("wrong live result")
				}
				data, err := os.ReadFile(path)
				if err != nil || fiveHash(data) != live.Evidence {
					t.Fatal("wrong evidence digest")
				}
				results[layout+"/"+mode] = live
				t.Logf("public trial %s/%s samples=%d readiness=%s frames=%d events=%d restored=%v", layout, mode, live.Samples, live.Readiness, live.Frames, live.Events, live.Restored)
			})
		}
	}

	if t.Failed() {
		return
	}
	// With a subtest filter, check just the selected files.
	if len(results) != 15 {
		for label, live := range results {
			layout, _, _ := strings.Cut(label, "/")
			path := filepath.Join(folder, layout+"-"+live.Mode+".json")
			_, review, stop := ninePortPeer(t, script, "review", live.Mode, layout, path)
			var replay ninePortSummary
			review(&replay)
			stop()
			if !reflect.DeepEqual(replay, live) {
				t.Fatal("offline review differs")
			}
		}
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "python3", "-I", "-B", script, "series", folder).Output()
	if err != nil {
		t.Fatal("series review", err)
	}
	var report struct {
		Trials map[string]ninePortSummary
		Keys   int
	}
	if err := json.Unmarshal(output, &report); err != nil {
		t.Fatal(err)
	}
	if report.Keys != 1260 || !reflect.DeepEqual(results, report.Trials) {
		t.Fatal("series differs from live trials")
	}
	t.Logf("offline review matched %d trials and %d distinct public keys", len(report.Trials), report.Keys)
}
