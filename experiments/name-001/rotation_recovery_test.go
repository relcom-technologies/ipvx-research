//go:build portlab && (darwin || linux)

package names

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type recoveryReply struct {
	Code     string `json:"code"`
	Head     string `json:"head"`
	Seq      uint64 `json:"seq"`
	Tail     string `json:"tail"`
	Decision string `json:"decision"`
}

type recoveryCommand struct {
	op, stop, tail string
	seq, checked   uint64
	event          historyEvent
}

func (c *recoveryCommand) decode(raw []byte) bool {
	e := &c.event
	return portObject(raw, map[string]any{
		"op": &c.op, "seq": &c.seq, "tail": &c.tail, "stop": &c.stop, "checked": &c.checked,
		"proof": &e.Proof, "successor": &e.Successor, "now": &e.Now, "trusted": &e.Trusted,
	}) && c.seq <= 32 && (c.checked == e.Now || c.op == "apply" && c.checked > e.Now)
}

func recoveryStart(p historyPort, initial historySnapshot) [32]byte {
	msg := append([]byte("IPvX/BOOTSTRAP-006/start\x00"), p.slot)
	for _, item := range [][]byte{p.local, p.policy, initial.Old} {
		h := sha256.Sum256(item)
		msg = append(msg, h[:]...)
	}
	return sha256.Sum256(binary.BigEndian.AppendUint64(msg, initial.Floor))
}

func recoveryBytes(s string, max int) ([]byte, bool) {
	if len(s) > 2*max {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil && hex.EncodeToString(b) == s
}

func (c recoveryCommand) digest(prior []byte) ([32]byte, bool) {
	proof, ok := recoveryBytes(c.event.Proof, 830)
	next, valid := recoveryBytes(c.event.Successor, 1003)
	if !ok || !valid || len(proof)+len(next) == 0 {
		return [32]byte{}, false
	}
	msg := append([]byte("IPvX/BOOTSTRAP-006/step\x00"), prior...)
	msg = binary.BigEndian.AppendUint64(msg, c.seq)
	msg = binary.BigEndian.AppendUint64(msg, c.event.Now)
	for _, item := range [][]byte{proof, next} {
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(item)))
		msg = append(msg, item...)
	}
	return sha256.Sum256(msg), true
}

// The decision and cursor share a single atomic record with the signed
// evidence and clock floor. The checksum assumes trusted local storage.
type recoveryState struct {
	Port     historySnapshot
	Seq      uint64
	Tail     [32]byte
	Decision string
}

func (s recoveryState) ack() recoveryReply {
	return recoveryReply{Code: "ACK", Seq: s.Seq, Tail: hex.EncodeToString(s.Tail[:]), Decision: s.Decision}
}

func (s recoveryState) record(start [32]byte, trial int) []byte {
	body, err := json.Marshal(s)
	if err != nil {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("IPvX/BOOTSTRAP-006/state\x00"))
	h.Write(start[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(trial)))
	h.Write(body)
	return h.Sum(body)
}

func (c recoveryCommand) run(dir *os.File, commissioned bool) recoveryReply {
	nack := recoveryReply{Code: "NACK"}
	storage := recoveryReply{Code: "STORAGE"}
	var seed portHistory
	raw, ok := readPortFile(filepath.Join(dir.Name(), "seed.json"))
	if !ok || !portObject(raw, map[string]any{
		"id": &seed.ID, "slot": &seed.Slot, "local": &seed.Local, "policy": &seed.Policy,
		"old": &seed.Old, "commissioned": &seed.Commissioned,
	}) || seed.ID < 1 {
		return storage
	}
	p, initial, ok := prepareHistory(seed)
	if !ok || seed.Local != hex.EncodeToString(p.local) || seed.Policy != hex.EncodeToString(p.policy) ||
		seed.Old != hex.EncodeToString(initial.Old) {
		return storage
	}
	start := recoveryStart(p, initial)
	path := filepath.Join(dir.Name(), "state.bin")
	var state recoveryState
	save := func(answer recoveryReply) recoveryReply {
		if !commitPort(dir, state.record(start, seed.ID), c.stop) {
			return storage
		}
		return answer
	}
	e := c.event
	if c.op == "commission" {
		if c.seq != 0 || c.tail != "" || c.stop != "" || !e.Trusted || e.Now != seed.Commissioned || e.Proof != "" || e.Successor != "" {
			return nack
		}
		if _, err := os.Lstat(path); commissioned || !os.IsNotExist(err) {
			return storage
		}
		state = recoveryState{Port: initial, Tail: start, Decision: "INITIAL"}
		return save(state.ack())
	}

	prior, ok := recoveryBytes(c.tail, 32)
	if !ok || len(prior) != 32 || (c.op != "probe" && c.op != "apply") {
		return nack
	}
	var digest [32]byte
	if c.op == "probe" {
		if c.stop != "" || e.Proof != "" || e.Successor != "" {
			return nack
		}
	} else {
		digest, ok = c.digest(prior)
		if !ok || c.seq == 0 || !e.Trusted || (c.stop != "" && c.stop != "before" && c.stop != "after") {
			return nack
		}
	}
	data, ok := readPortFile(path)
	if !ok || len(data) <= sha256.Size || json.Unmarshal(data[:len(data)-sha256.Size], &state) != nil ||
		!bytes.Equal(data, state.record(start, seed.ID)) || !p.checkStored(state.Port, initial) ||
		state.Seq > 32 || state.Decision == "" || (state.Seq == 0 && (state.Tail != start || state.Decision != "INITIAL")) {
		return storage
	}

	if c.op == "probe" {
		if c.seq != state.Seq || [32]byte(prior) != state.Tail {
			return recoveryReply{Code: "WAIT_SYNC"}
		}
		if !e.Trusted || e.Now < state.Port.Floor || len(state.Port.Conflict) != 0 {
			return recoveryReply{Code: "REJECT"}
		}
		observed := p.step(&state.Port, e)
		return save(recoveryReply{Code: observed.Code, Head: observed.Head})
	}

	// A lost ACK can be retried after a probe has advanced the clock.
	// Reproduce only the saved receipt. Never use it to release a head.
	if c.seq == state.Seq && digest == state.Tail {
		return state.ack()
	}
	if c.seq != state.Seq+1 || [32]byte(prior) != state.Tail || e.Now < seed.Commissioned || c.checked < state.Port.Floor {
		return nack
	}
	// The receipt binds the original queue time. Admission and freshness
	// depend on the trusted time of actual delivery, even after a restart.
	e.Now = c.checked
	state.Decision = p.step(&state.Port, e).Code
	state.Seq, state.Tail = c.seq, digest
	return save(state.ack())
}

// One trusted local controller supplies the expected cursor on each probe.
// This worker cannot detect a rollback of both the controller and the port.
func TestRecoveryWorker(t *testing.T) {
	dir, err := os.OpenFile(os.Getenv("IPVX_PORT_HOME"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	var commissioned bool
	if err == nil {
		defer dir.Close()
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		_, statErr := os.Lstat(filepath.Join(dir.Name(), "state.bin"))
		commissioned = !os.IsNotExist(statErr)
	}
	out := json.NewEncoder(os.Stdout)
	in := bufio.NewReaderSize(os.Stdin, portFileLimit)
	for {
		line, readErr := in.ReadSlice('\n')
		if readErr != nil && len(line) == 0 {
			return
		}
		var c recoveryCommand
		answer := recoveryReply{Code: "NACK"}
		if err != nil {
			answer.Code = "STORAGE"
		} else if readErr == nil && c.decode(line) {
			answer = c.run(dir, commissioned)
			if answer.Code == "ACK" {
				commissioned = true
			}
		}
		// Discard the whole oversized line, including any valid suffix.
		for readErr == bufio.ErrBufferFull {
			_, readErr = in.ReadSlice('\n')
		}
		if out.Encode(answer) != nil || answer.Code == "STORAGE" {
			return
		}
	}
}
