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
		t.Run("python-router/"+initiator, func(t *testing.T) {
			mixedSession(t, initiator, "router")
		})
		t.Run("go-router/"+initiator, func(t *testing.T) {
			mixedSession(t, initiator, "endpoint")
		})
	}
}

func ninePeer(t *testing.T, script string, args ...string) (func(any), func(any), func()) {
	t.Helper()
	return ninePortPeer(t, "../../route-009/"+script, args...)
}

func ninePortPeer(t *testing.T, script string, args ...string) (func(any), func(any), func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "python3", append([]string{"-I", "-B", script}, args...)...)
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
		if cmd.ProcessState == nil {
			cancel()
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
	receive := func(v any) {
		t.Helper()
		if err := in.Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	finish := func() {
		t.Helper()
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	return write, receive, finish
}

func mixedSession(t *testing.T, initiator, pythonRole string) {
	t.Helper()
	local, peer := 1, 3
	if pythonRole == "endpoint" {
		local, peer = 3, 1
	}
	write, receive, finish := ninePeer(t, "mixed_peer.py", initiator, pythonRole)
	type message struct {
		Roster                 [][]string
		Frame, Session, Action string
	}
	read := func() message {
		t.Helper()
		var m message
		receive(&m)
		return m
	}

	a := newActor(local)
	public := []string{hx(a.public[0][:]), hx(a.public[1][:])}
	write(public)
	roster := read().Roster
	if len(roster) != 42 || len(roster[local-1]) != 2 || roster[local-1][0] != public[0] || roster[local-1][1] != public[1] {
		t.Fatal("wrong public roster")
	}
	r := fiveReplay{t: t}
	r.setup(roster, map[string]bool{})
	r.local, r.test.Now = nft(uint64(local)), epoch+3
	r.floors = map[id]uint64{}
	a.ms, a.view, a.trust.Profile = 3000, &r.state, [32]byte(r.profile)
	var kinds []byte
	send := func(m meta) {
		q := a.take(m["ticket"].(uint64))
		if q.peer != peer {
			t.Fatal("wrong physical port")
		}
		kinds = append(kinds, q.raw[20])
		write(map[string]string{"frame": hx(q.raw)})
	}
	if initiator == "go" {
		send(a.hello(peer))
	}
	for a.links[peer].id == (id{}) {
		raw := unhex(read().Frame)
		result := a.receive(peer, raw)
		kinds = append(kinds, raw[20])
		if next := result["out"]; next != nil {
			send(next.(meta))
		}
	}
	if !bytes.Equal(kinds, []byte{1, 2, 3}) {
		t.Fatalf("unexpected handshake sequence %v", kinds)
	}
	session := a.links[peer].id
	if read().Session != hx(session[:]) {
		t.Fatal("different installed sessions")
	}
	if local == 1 {
		send(a.announce(peer, nil))
		accepted := read()
		if accepted.Action != "CACHE_ROUTE" || accepted.Session != hx(session[:]) {
			t.Fatal("Python did not admit the signed advertisement on the installed session")
		}
	} else {
		// Stop at admission. This single link has no downstream port.
		raw := unhex(read().Frame)
		action, code := a.view.receive(raw)
		if code != "" || action != "CACHE_ROUTE" {
			t.Fatalf("Go route admission: %s %s", action, code)
		}
		f, code := decode(raw, a.view.profile)
		if code != "" || f.session != session || len(f.path) != 1 || f.path[0] != nft(1) ||
			f.seq != 1 || a.view.floors[session] != 1 {
			t.Fatal("wrong origin, session or sequence on signed advertisement")
		}
	}
	finish()
}
