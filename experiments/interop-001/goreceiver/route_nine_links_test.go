//go:build stacklab && links9

package main

import (
	"encoding/binary"
	"io"
	"os"
	"testing"

	"github.com/relcom-technologies/ipvx-research/experiments/interop-001/goreceiver/routeattempt"
)

// Only the surrounding stack can authenticate and admit an event. This
// adapter consumes the exercise's ordered, already classified records.
type deviceLink struct {
	slot                             routeattempt.Slot
	session                          id
	installed, provisional, answered bool
	sent, received                   uint64
}

type deviceSend struct {
	kind, port byte
	binding    id
}

type twoPortDevice struct {
	links     [2]deviceLink
	recovery  bool
	preferred byte
	owed      deviceSend
}

func (d *twoPortDevice) ready() bool {
	for _, p := range d.links {
		if !p.installed || p.provisional {
			return false
		}
	}
	return true
}

func (d *twoPortDevice) probe(port byte) bool {
	p := &d.links[port]
	if d.recovery {
		return p.provisional || !p.installed && !p.answered
	}
	return !p.installed && d.preferred&(1<<port) != 0
}

func (d *twoPortDevice) apply(op, port byte, raw, profile []byte) byte {
	if op <= 1 {
		if port > 3 || len(raw) != 0 {
			return 0
		}
		*d = twoPortDevice{recovery: op == 1, preferred: port}
		return 1
	}
	if (op != 2 && op != 3) || port > 1 {
		return 0
	}
	f, code := decode(raw, profile)
	if code != "" || f.kind > 6 {
		return 0
	}
	tx := op == 3
	short := f.kind == 4 && len(f.path) == 1
	binding := f.session
	if f.kind == 2 {
		binding = id(f.b[80:]) // echoed initiator nonce
	}
	if d.owed.kind != 0 {
		if !tx || d.owed != (deviceSend{f.kind, port, binding}) || f.kind == 4 && !short {
			return 0
		}
	} else if tx && (f.kind == 2 || f.kind == 3 || short) {
		return 0
	}

	p := &d.links[port]
	preferred := d.preferred&(1<<port) != 0
	switch f.kind {
	case 1:
		nonce := id(f.b[40:])
		if tx {
			if !d.probe(port) {
				return 0
			}
			p.slot.Start(routeattempt.Challenge, nonce)
		} else if d.recovery && preferred && !p.installed {
			return 6
		} else {
			d.owed = deviceSend{2, port, nonce}
		}
	case 2:
		if tx {
			p.slot.Start(routeattempt.Confirm, f.session)
			if d.recovery && !preferred {
				p.answered = true
			}
		} else {
			if !p.slot.Matches(routeattempt.Challenge, binding) {
				return 2
			}
			d.owed = deviceSend{3, port, f.session}
		}
	case 3:
		// The owed ID alone does not establish that the outgoing CONFIRM
		// echoes the currently outstanding HELLO on this port.
		if tx {
			if !p.slot.Complete(routeattempt.Challenge, id(f.b[80:])) {
				return 0
			}
		} else if !p.slot.Complete(routeattempt.Confirm, f.session) {
			return 2
		}
		if !tx && (p.installed || d.recovery) {
			d.owed = deviceSend{4, port, f.session}
		}
		*p = deviceLink{session: f.session, installed: true, provisional: tx && d.recovery, answered: p.answered}
	default:
		if !p.installed || p.session != f.session {
			return 3
		}
		if tx && (p.sent == ^uint64(0) || f.seq != p.sent+1) || !tx && f.seq <= p.received {
			return 4
		}
		if short && (f.seq != 1 || !tx && !p.provisional) {
			return 0
		}
		if !tx && f.kind == 4 {
			p.received, p.provisional = f.seq, false
			if short {
				return 7
			}
			if !d.ready() {
				return 5
			}
		} else if !short && !d.ready() {
			return 0
		} else if tx {
			p.sent = f.seq
		} else {
			p.received = f.seq
		}
	}
	if tx {
		d.owed = deviceSend{}
	}
	return 1
}

func (d *twoPortDevice) answer(decision byte) (out [201]byte) {
	out[0], out[3], out[4] = decision, d.owed.kind, d.owed.port
	copy(out[5:37], d.owed.binding[:])
	if d.ready() {
		out[1] = 1
	}
	for i, p := range d.links {
		if d.probe(byte(i)) {
			out[2] |= 1 << i
		}
		link := out[37+82*i:][:82]
		copy(link[:33], p.slot[:])
		copy(link[33:65], p.session[:])
		for bit, set := range [...]bool{p.installed, p.provisional, p.answered} {
			if set {
				link[65] |= 1 << bit
			}
		}
		binary.BigEndian.PutUint64(link[66:74], p.sent)
		binary.BigEndian.PutUint64(link[74:], p.received)
	}
	return out
}

func TestRouteNineDeviceLinks(t *testing.T) {
	src, dst := os.Getenv("IPVX_LINKS_TASK"), os.Getenv("IPVX_LINKS_ANSWER")
	if src == "" || dst == "" {
		t.Fatal("set IPVX_LINKS_TASK and IPVX_LINKS_ANSWER")
	}
	const limit = 32 << 20
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	task, err := io.ReadAll(io.LimitReader(in, limit+1))
	if closeErr := in.Close(); closeErr != nil || err != nil {
		t.Fatal("reading task", err, closeErr)
	}
	if len(task) < 68 || len(task) > limit || task[64] > 1 || task[65] > 3 || u16(task[66:]) != 0 {
		t.Fatal("invalid task size or initial reset")
	}
	out := append([]byte(nil), task[:32]...)
	var device twoPortDevice
	for records := task[64:]; len(records) != 0; {
		if len(records) < 4 {
			t.Fatal("truncated record header")
		}
		n := u16(records[2:])
		if n > 1514 || n > len(records)-4 || len(out)+201 > limit {
			t.Fatal("invalid record length or answer size")
		}
		code := device.apply(records[0], records[1], records[4:4+n], task[32:64])
		answer := device.answer(code)
		out = append(out, answer[:]...)
		records = records[4+n:]
	}
	file, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, err := file.Write(out)
	if closeErr := file.Close(); err != nil || n != len(out) || closeErr != nil {
		t.Fatal("writing answer", err, closeErr)
	}
}
