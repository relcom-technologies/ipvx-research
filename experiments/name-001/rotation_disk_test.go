//go:build portlab && (darwin || linux)

package names

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A private, trusted directory belongs to a single laboratory port.
// A synchronized rename tests process interruption. Nothing here detects
// restoration of an intact older directory or simulates physical power loss.
const portFileLimit = 8192

// Require every listed field exactly once, with its exact spelling and
// type. In particular, omitted time or trust fields cannot default to zero.
func portObject(raw []byte, fields map[string]any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		name, err := decoder.Token()
		key, ok := name.(string)
		if err != nil || !ok || fields[key] == nil {
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(value, []byte("null")) || json.Unmarshal(value, fields[key]) != nil {
			return false
		}
		delete(fields, key)
	}
	end, err := decoder.Token()
	return err == nil && end == json.Delim('}') && len(fields) == 0 && decoder.Decode(&token) == io.EOF
}

type portCommand struct {
	op, stop string
	event    historyEvent
}

func (c *portCommand) decode(raw []byte) bool {
	var event json.RawMessage
	if !portObject(raw, map[string]any{"op": &c.op, "stop": &c.stop, "event": &event}) ||
		(c.stop != "" && c.stop != "before" && c.stop != "after") {
		return false
	}
	if c.op == "commission" {
		return portObject(event, nil)
	}
	e := &c.event
	return c.op == "observe" && portObject(event, map[string]any{
		"now": &e.Now, "trusted": &e.Trusted, "restart": &e.Restart,
		"proof": &e.Proof, "successor": &e.Successor,
	})
}

func readPortFile(path string) ([]byte, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > portFileLimit {
		f.Close()
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, portFileLimit+1))
	return raw, f.Close() == nil && err == nil && int64(len(raw)) == info.Size()
}

// Bind the record to the provisioned settings, including the initial
// evidence, commissioning time and trial ID. This is a damage checksum,
// not authentication against a party with access to local storage.
func portRecord(seed portHistory, state historySnapshot) []byte {
	config, configErr := json.Marshal(seed)
	body, err := json.Marshal(state)
	if configErr != nil || err != nil {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("IPvX/BOOTSTRAP-005/state\x00"))
	h.Write(config)
	h.Write(body)
	return h.Sum(body)
}

func (p historyPort) checkStored(s, initial historySnapshot) bool {
	if s.Binding != initial.Binding || s.Floor < initial.Floor || !bytes.Equal(s.Old, initial.Old) {
		return false
	}
	if len(s.Approval) == 0 {
		return len(s.Installed) == 0 && len(s.Conflict) == 0
	}
	if s.Floor < p.at {
		return false
	}
	first, ok := p.first(s.Old, p.at)
	if !ok {
		return false
	}
	target, ok := p.target(first, s.Approval)
	if !ok {
		return false
	}
	if len(s.Conflict) != 0 {
		other, valid := p.target(first, s.Conflict)
		if !valid || other == target {
			return false
		}
	}
	if len(s.Installed) != 0 {
		// Check the permanent binding at handover. step separately checks
		// the current signed time and name expiry before disclosing a head.
		ids, err := RotateWitnesses(p.local, p.policy, s.Old, s.Installed, s.Approval, p.slot, p.at, true)
		if err != nil || ids != [2][32]byte{first.Identity, target.id} {
			return false
		}
	}
	return true
}

func commitPort(dir *os.File, record []byte, stop string) bool {
	if len(record) <= sha256.Size || len(record) > portFileLimit {
		return false
	}
	tmp, err := os.CreateTemp(dir.Name(), ".pending-*")
	if err != nil {
		return false
	}
	path := tmp.Name()
	defer func() {
		if path != "" {
			os.Remove(path)
		}
	}()
	n, err := tmp.Write(record)
	synced := err == nil && n == len(record) && tmp.Sync() == nil
	if tmp.Close() != nil || !synced {
		return false
	}
	// A crash can leave a pending file. Readers use state.bin exclusively.
	if stop == "before" {
		os.Exit(73)
	}
	if os.Rename(path, filepath.Join(dir.Name(), "state.bin")) != nil {
		return false
	}
	path = ""
	if dir.Sync() != nil {
		return false
	}
	if stop == "after" {
		os.Exit(74)
	}
	return true
}

func (c portCommand) apply(dir *os.File) (historyDecision, bool) {
	var zero historyDecision
	var seed portHistory
	raw, ok := readPortFile(filepath.Join(dir.Name(), "seed.json"))
	if !ok || !portObject(raw, map[string]any{
		"id": &seed.ID, "slot": &seed.Slot, "local": &seed.Local, "policy": &seed.Policy,
		"old": &seed.Old, "commissioned": &seed.Commissioned,
	}) || seed.ID < 1 {
		return zero, false
	}
	p, initial, ok := prepareHistory(seed)
	if !ok {
		return zero, false
	}

	path := filepath.Join(dir.Name(), "state.bin")
	var state historySnapshot
	var event historyEvent
	if c.op == "commission" {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return zero, false
		}
		state = initial
		event = historyEvent{Now: seed.Commissioned, Trusted: true}
	} else {
		// The controller owns process restarts. Every command opens the
		// committed file afresh, irrespective of the history's restart bit.
		data, ok := readPortFile(path)
		if !ok || len(data) <= sha256.Size || json.Unmarshal(data[:len(data)-sha256.Size], &state) != nil ||
			!bytes.Equal(portRecord(seed, state), data) || !p.checkStored(state, initial) {
			return zero, false
		}
		event = c.event
	}
	answer := p.step(&state, event)
	if !commitPort(dir, portRecord(seed, state), c.stop) {
		return zero, false
	}
	return answer, true
}

func TestPortWorker(t *testing.T) {
	out := json.NewEncoder(os.Stdout)
	fail := func() { _ = out.Encode(historyDecision{Code: "STORAGE"}) }
	dir, err := os.Open(os.Getenv("IPVX_PORT_HOME"))
	if err == nil {
		defer dir.Close()
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, portFileLimit), portFileLimit)
	for in.Scan() {
		var c portCommand
		if err != nil || !c.decode(in.Bytes()) {
			fail()
			return
		}
		answer, ok := c.apply(dir)
		if !ok {
			fail()
			return
		}
		if out.Encode(answer) != nil {
			return
		}
	}
	if in.Err() != nil {
		fail()
	}
}
