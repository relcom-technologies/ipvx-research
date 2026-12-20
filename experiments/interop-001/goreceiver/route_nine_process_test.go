//go:build stacklab && (darwin || linux)

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"
)

// Only the test child accesses this record in its own private directory.
// The host and local account are trusted. This is not a storage format
// for devices. Only public registrations and ordinary frame contents
// leave the child alongside the test observations.
const nineRecord = "local.bin"
const nineRecordSize = ed25519.SeedSize + 32 + 80

func saveNineRecord(t *testing.T, keys *actor, checkpoint []byte) {
	data := append(keys.key.Seed(), keys.encryption.Bytes()...)
	data = append(data, checkpoint...)
	if len(data) != nineRecordSize {
		t.Fatal("invalid record length")
	}
	f, err := os.OpenFile(nineRecord, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

func loadNineRecord() (*actor, []byte, error) {
	info, err := os.Lstat(nineRecord)
	if err != nil || info.Mode() != 0600 || info.Size() != nineRecordSize {
		return nil, nil, errors.New("missing or invalid private record")
	}
	data, err := os.ReadFile(nineRecord)
	if err != nil || len(data) != nineRecordSize {
		return nil, nil, errors.New("incomplete private record")
	}
	key := ed25519.NewKeyFromSeed(data[:32])
	enc, err := ecdh.X25519().NewPrivateKey(data[32:64])
	if err != nil {
		return nil, nil, errors.New("invalid encryption key")
	}
	public := [2][32]byte{[32]byte(key.Public().(ed25519.PublicKey)), [32]byte(enc.PublicKey().Bytes())}
	return &actor{key: key, encryption: enc, public: public}, bytes.Clone(data[64:]), nil
}

// Negative controls for the local record. No real credentials are used.
func TestRouteNineRecord(t *testing.T) {
	t.Chdir(t.TempDir())
	reject := func() {
		t.Helper()
		if _, _, err := loadNineRecord(); err == nil {
			t.Fatal("invalid record accepted")
		}
	}
	reject()
	if _, err := os.Lstat(nineRecord); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing record regenerated")
	}
	keys := newActor(3)
	checkpoint := bytes.Repeat([]byte{1}, 80)
	saveNineRecord(t, keys, checkpoint)
	loaded, saved, err := loadNineRecord()
	if err != nil || loaded.public != keys.public || !bytes.Equal(saved, checkpoint) {
		t.Fatal("private record round trip")
	}
	if err := os.Chmod(nineRecord, 0400); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Chmod(nineRecord, 0600); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{nineRecordSize - 1, nineRecordSize + 1} {
		if err := os.Truncate(nineRecord, size); err != nil {
			t.Fatal(err)
		}
		reject()
	}
}

type nineStart struct {
	Wiring  nineWiring
	Restart bool
}
type nineRegistration struct {
	PID    int
	Public []string
}
type nineRequest struct {
	Event  nineEvent
	Roster [][]string
}
type nineObservation struct {
	Result nineResult
	Totals nineTotals
	Idle   bool
}

func (a *nineRouter) checkEmpty(t *testing.T) {
	if len(a.view.sessions)+len(a.view.floors)+len(a.routes)+len(a.pending)+len(a.view.outbox) != 0 ||
		a.serial != 0 || a.counts != [7]int{} || a.transitions != (nineTransitions{Boots: 1}) {
		t.Fatal("nonempty volatile router state")
	}
	for peer, s := range a.snapshot() {
		if s != (nineSnapshot{}) || a.ports[peer].next.id != (id{}) || a.ports[peer].next.sent != 0 {
			t.Fatal("nonempty port state")
		}
	}
}

// A child gets its local ports, the public roster and its ordinary input
// events. It does not get the scenario, expected results or halt command.
func TestRouteNineChild(t *testing.T) {
	if os.Getenv("IPVX_ROUTE_NINE_CHILD") != "1" {
		return
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var start nineStart
	if err := in.Decode(&start); err != nil {
		t.Fatal(err)
	}
	var keys *actor
	var checkpoint []byte
	if start.Restart {
		var err error
		keys, checkpoint, err = loadNineRecord()
		if err != nil {
			t.Fatal(err)
		}
	} else {
		keys = newActor(3)
	}
	w := start.Wiring
	local := &actor{n: w.Node, key: keys.key, public: keys.public}
	a := &nineRouter{nineLinks: &nineLinks{actor: local}, left: w.Left, right: w.Right, checkpoint: checkpoint}
	if err := out.Encode(nineRegistration{os.Getpid(), a.registration()}); err != nil {
		t.Fatal(err)
	}
	for {
		var req nineRequest
		if err := in.Decode(&req); err == io.EOF && a.view != nil {
			a.finished(t)
			return
		} else if err != nil {
			t.Fatal(err)
		}
		first := a.view == nil
		if req.Event.Node != a.n || first != (req.Event.Op == "boot") || first != (req.Roster != nil) {
			t.Fatal("unexpected child event")
		}
		if first {
			a.boot(t, req.Roster, start.Restart)
			a.checkEmpty(t)
			if !start.Restart {
				saveNineRecord(t, keys, a.checkpoint)
			}
		}
		result := a.step(req.Event)
		if err := out.Encode(nineObservation{result, nineTotals{a.counts, a.transitions}, a.idle()}); err != nil {
			t.Fatal(err)
		}
	}
}

type nineChild struct {
	cmd    *exec.Cmd
	ctx    context.Context
	in     io.WriteCloser
	out    io.ReadCloser
	read   *json.Decoder
	stderr bytes.Buffer
}

func (c *nineChild) call(t *testing.T, request, response any) {
	t.Helper()
	if err := json.NewEncoder(c.in).Encode(request); err != nil {
		t.Fatal(err)
	}
	if err := c.read.Decode(response); err != nil {
		t.Fatal("child response", err)
	}
}

func (c *nineChild) stop(t *testing.T, forced bool) {
	t.Helper()
	if forced {
		// Target only the child this test started. Keep its input open.
		if err := c.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	} else if err := c.in.Close(); err != nil {
		t.Fatal(err)
	}
	tail, err := io.ReadAll(io.LimitReader(io.MultiReader(c.read.Buffered(), c.out), 128))
	if err != nil || len(tail) == 128 {
		t.Fatal("missing child EOF")
	}
	exit := c.cmd.Wait()
	if c.ctx.Err() != nil || c.stderr.Len() != 0 {
		t.Fatal("child timeout or diagnostic")
	}
	if forced {
		var failure *exec.ExitError
		if !errors.As(exit, &failure) || len(bytes.TrimSpace(tail)) != 0 {
			t.Fatal("unexpected output or exit at halt")
		}
		status, ok := failure.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			t.Fatal("missing SIGKILL confirmation")
		}
	} else if exit != nil || string(bytes.TrimSpace(tail)) != "PASS" {
		t.Fatal("unclean child exit")
	}
}

type nineProcess struct {
	w      nineWiring
	dir    string
	child  *nineChild
	public []string
	prior  nineTotals
	oldPID int
	last   nineObservation
}

func (p *nineProcess) launch(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	c := &nineChild{ctx: ctx, cmd: exec.CommandContext(ctx, exe, "-test.run=^TestRouteNineChild$")}
	c.cmd.Env = []string{"IPVX_ROUTE_NINE_CHILD=1"}
	c.cmd.Dir = p.dir
	c.cmd.Stderr = &c.stderr
	if c.in, err = c.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if c.out, err = c.cmd.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.in.Close()
		if c.cmd.ProcessState == nil {
			cancel()
			c.cmd.Wait()
		}
	})
	c.read = json.NewDecoder(c.out)
	var r nineRegistration
	c.call(t, nineStart{p.w, p.oldPID != 0}, &r)
	if r.PID != c.cmd.Process.Pid || r.PID == p.oldPID || len(r.Public) != 2 {
		t.Fatal("invalid process registration")
	}
	if p.oldPID != 0 && !slices.Equal(r.Public, p.public) {
		t.Fatal("changed public keys")
	}
	p.public, p.child = r.Public, c
}

func (p *nineProcess) registration() []string { return p.public }

func (p *nineProcess) handle(t *testing.T, e nineEvent, roster [][]string) any {
	t.Helper()
	if e.Op == "halt" {
		if p.child == nil || p.oldPID != 0 || !p.last.Idle || e.US != 13_600_000 || (e.Node != 7 && e.Node != 13) {
			t.Fatal("unexpected halt")
		}
		p.child.stop(t, true)
		p.oldPID, p.prior = p.child.cmd.Process.Pid, p.last.Totals
		p.child, p.last = nil, nineObservation{}
		return true
	}
	if p.child == nil {
		if e.Op != "boot" || e.US != 20_100_500 {
			t.Fatal("event while down or wrong restart time")
		}
		p.launch(t)
	}
	req := nineRequest{Event: e}
	if e.Op == "boot" {
		req.Roster = roster
	}
	var observation nineObservation
	p.child.call(t, req, &observation)
	p.last = observation
	return observation.Result
}

func (p *nineProcess) finish(t *testing.T) nineTotals {
	t.Helper()
	if p.child == nil || !p.last.Idle {
		t.Fatal("incomplete router")
	}
	p.child.stop(t, false)
	total := p.last.Totals
	if p.oldPID != 0 {
		if total.Counts[5] != 2 || total.Counts[6] != 2 {
			t.Fatalf("router %d replacement forwarded DATA=%d RECEIPT=%d", p.w.Node, total.Counts[5], total.Counts[6])
		}
		t.Logf("router %d confirmed SIGKILL, fresh boot, DATA=%d RECEIPT=%d", p.w.Node, total.Counts[5], total.Counts[6])
		for i, n := range p.prior.Counts {
			total.Counts[i] += n
		}
		total.Transitions.Boots += p.prior.Transitions.Boots
		total.Transitions.Installs += p.prior.Transitions.Installs
		total.Transitions.Replacements += p.prior.Transitions.Replacements
		total.Transitions.Direct += p.prior.Transitions.Direct
	}
	t.Logf("router %d clean exit", p.w.Node)
	return total
}

func TestRouteNineProcesses(t *testing.T) {
	testNineMesh(t, true, func(t *testing.T, w nineWiring) nineParticipant {
		p := &nineProcess{w: w, dir: t.TempDir()}
		if err := os.Chmod(p.dir, 0700); err != nil {
			t.Fatal(err)
		}
		p.launch(t)
		return p
	})
}
