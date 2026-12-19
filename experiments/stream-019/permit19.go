package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	header19  = 2_000_000_000
	renewal19 = 3_000_000
)

// One serialized local queue per opening. The simulator supplies the clock,
// approved renewal schedule and local read status. Peers supply none of them.
type permit19 struct {
	local                gate
	scope                [32]byte
	now, until, renewals uint64
	refusal              byte
	err                  error
}

func newPermit19(scope [32]byte) (*permit19, error) {
	p := &permit19{scope: scope}
	if err := p.call19(0, open, 0, maxGrant, [32]byte{}); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *permit19) reason() byte       { return p.refusal }
func (p *permit19) extensions() uint64 { return p.renewals }

// Run every intervening simulated renewal at its scheduled time. An idle
// interval in this model includes these local events. It is not a clock
// recovery mechanism for a suspended process.
func (p *permit19) advance(us uint64) error {
	if p.err != nil {
		return p.err
	}
	// Stop at the first unconditional expiry, before converting to ns.
	if us > maxAge {
		us = maxAge
	}
	for p.until < maxAge {
		due := (p.renewals + 1) * renewal19
		if due > us {
			break
		}
		until := due + maxGrant
		if until > maxAge {
			until = maxAge
		}
		if err := p.call19(due, extend, 0, until, [32]byte{}); err != nil {
			return err
		}
		p.renewals++
	}
	return p.call19(us, observe, 0, 0, [32]byte{})
}

func (p *permit19) stage(raw []byte) error {
	return p.call19(p.now, hold, 0, 0, sha256.Sum256(raw))
}

func (p *permit19) emit(raw []byte, status byte) error {
	return p.call19(p.now, release, status, 0, sha256.Sum256(raw))
}

func (p *permit19) call19(at uint64, op, status byte, proposal uint64, token [32]byte) error {
	if p.err != nil {
		return p.err
	}
	ns := at * 1000
	in := request{'I', 'X', 'G', '1', op, status}
	be := binary.BigEndian
	be.PutUint64(in[8:16], ns)
	be.PutUint64(in[16:24], header19*second+ns)
	be.PutUint64(in[24:32], header19)
	be.PutUint64(in[32:40], header19)
	be.PutUint64(in[40:48], proposal)
	copy(in[48:80], p.scope[:])
	copy(in[80:], token[:])

	var out reply
	p.local.respond(&in, &out)
	// With fixed UTC offset and a fresh header the ceiling stays at maxAge.
	until := p.until
	if op == open || op == extend {
		until = proposal
	}
	code := out[5]
	want := reply{'I', 'X', 'A', '1', op, code}
	if code == ok {
		be.PutUint64(want[8:16], maxAge)
		be.PutUint64(want[16:24], until)
		if op == release {
			copy(want[24:], token[:])
		}
	}
	if out != want || code > queue {
		code = format
	}
	if code != ok {
		p.local = gate{stopped: true}
		p.refusal = code
		p.err = fmt.Errorf("IXG1 refusal %d", code)
		return p.err
	}
	p.now, p.until = at, until
	return nil
}
