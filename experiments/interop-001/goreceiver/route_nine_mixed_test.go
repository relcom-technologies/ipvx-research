//go:build stacklab

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"testing"
	"time"
)

// The two processes exchange public registrations and ordinary Ethernet
// frames on pipes. Signing keys remain inside the producing process.
func TestRouteNineMixedSession(t *testing.T) {
	for _, initiator := range []string{"python", "go"} {
		t.Run(initiator, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "../../route-009/mixed_peer.py", initiator)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var errors bytes.Buffer
			cmd.Stderr = &errors
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				stdin.Close()
				cancel()
				if cmd.ProcessState == nil {
					cmd.Wait()
				}
				if errors.Len() != 0 {
					t.Log(errors.String())
				}
			})
			in, out := json.NewDecoder(stdout), json.NewEncoder(stdin)
			write := func(v any) {
				t.Helper()
				if err := out.Encode(v); err != nil {
					t.Fatal(err)
				}
			}
			type message struct {
				Roster                 [][]string
				Frame, Session, Action string
			}
			read := func() message {
				t.Helper()
				var m message
				if err := in.Decode(&m); err != nil {
					t.Fatal(err)
				}
				return m
			}

			a := newActor(1)
			public := []string{hx(a.public[0][:]), hx(a.public[1][:])}
			write(public)
			roster := read().Roster
			if len(roster) != 42 || len(roster[0]) != 2 || roster[0][0] != public[0] || roster[0][1] != public[1] {
				t.Fatal("wrong public roster")
			}
			r := fiveReplay{t: t}
			r.setup(roster, map[string]bool{})
			r.local, r.test.Now = nft(1), epoch+3
			r.floors = map[id]uint64{}
			a.ms, a.view, a.trust.Profile = 3000, &r.state, [32]byte(r.profile)
			var kinds []byte
			send := func(m meta) {
				q := a.take(m["ticket"].(uint64))
				if q.peer != 3 {
					t.Fatal("wrong physical port")
				}
				kinds = append(kinds, q.raw[20])
				write(map[string]string{"frame": hx(q.raw)})
			}
			if initiator == "go" {
				send(a.hello(3))
			}
			for a.links[3].id == (id{}) {
				raw := unhex(read().Frame)
				result := a.receive(3, raw)
				kinds = append(kinds, raw[20])
				if next := result["out"]; next != nil {
					send(next.(meta))
				}
			}
			if !bytes.Equal(kinds, []byte{1, 2, 3}) {
				t.Fatalf("unexpected handshake sequence %v", kinds)
			}
			session := a.links[3].id
			if read().Session != hx(session[:]) {
				t.Fatal("different installed sessions")
			}
			send(a.announce(3, nil))
			accepted := read()
			if accepted.Action != "CACHE_ROUTE" || accepted.Session != hx(session[:]) {
				t.Fatal("return route was not admitted on the installed session")
			}
			stdin.Close()
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
