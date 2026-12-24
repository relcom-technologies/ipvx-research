// STREAM-018 evaluates one opening using only fixed-width local records.
package main

import (
	"encoding/binary"
	"io"
	"os"
)

const (
	open byte = 1 + iota
	extend
	hold
	release
	observe
)

const (
	ok byte = iota
	format
	binding
	timeFault
	unavailable
	revoked
	expired
	grant
	closed
	queue
)

const (
	second        = 1_000_000_000
	maxHeader     = 4_000_000_000
	maxSample     = maxHeader * second
	maxCorrection = 5 * second
	maxAge        = 190_000_000
	maxGrant      = 4_500_000
)

type request [112]byte
type reply [56]byte

type gate struct {
	opened, stopped                     bool
	scope, pending                      [32]byte
	c, l                                uint64
	origin, lastM                       int64
	firstOffset, lastOffset, peakOffset int64
	expiry                              uint64
}

func outside(a, b int64) bool {
	d := a - b
	return d < -maxCorrection || d > maxCorrection
}

func (g *gate) apply(r *request, out *reply) byte {
	if g.stopped {
		return closed
	}
	op, status := r[4], r[5]
	be := binary.BigEndian
	m, w := be.Uint64(r[8:16]), be.Uint64(r[16:24])
	c, l := be.Uint64(r[24:32]), be.Uint64(r[32:40])
	u := be.Uint64(r[40:48])
	scope, token := [32]byte(r[48:80]), [32]byte(r[80:112])
	proposing := op == open || op == extend
	if string(r[:4]) != "IXG1" || op < open || op > observe || status > 3 ||
		r[6] != 0 || r[7] != 0 || m > maxSample || w > maxSample ||
		c > maxHeader || l > maxHeader || c > l || scope == [32]byte{} ||
		(!proposing && u != 0) || (op == hold || op == release) != (token != [32]byte{}) {
		return format
	}
	if !g.opened {
		if op != open {
			return binding
		}
	} else if op == open || scope != g.scope || c != g.c || l != g.l {
		return binding
	}

	// Checked samples and their pairwise offset differences fit int64.
	now := int64(m)
	offset := int64(w) - now
	if status == 3 || l > w/second+5 || (g.opened &&
		(now < g.lastM || outside(offset, g.firstOffset) || outside(offset, g.lastOffset))) {
		return timeFault
	}
	if status == 1 {
		return unavailable
	}
	if status == 2 {
		return revoked
	}

	// The first offset can be negative. A later backward correction cannot
	// restore any time lost to the greatest offset seen so far.
	origin, peak := g.origin, g.peakOffset
	if !g.opened {
		origin, peak = now, offset
	} else if offset > peak {
		peak = offset
	}
	budget := (int64(c)+1801)*second - peak - origin
	if budget <= 0 {
		return expired
	}
	ceiling := uint64(budget / 1000)
	if ceiling > maxAge {
		ceiling = maxAge
	}
	elapsed := uint64(now - origin)
	if elapsed >= 1000*ceiling || (g.opened && elapsed >= 1000*g.expiry) {
		return expired
	}
	expiry := g.expiry
	if proposing {
		// Never convert or multiply an untrusted grant proposal.
		if u <= expiry || u > ceiling || u > elapsed/1000+maxGrant {
			return grant
		}
		expiry = u
	} else if expiry > ceiling {
		expiry = ceiling
	}

	switch op {
	case hold:
		if g.pending != [32]byte{} {
			return queue
		}
		g.pending = token
	case release:
		if g.pending != token {
			return queue
		}
		copy(out[24:], token[:])
		g.pending = [32]byte{}
	}
	if !g.opened {
		g.opened = true
		g.scope, g.c, g.l = scope, c, l
		g.origin, g.firstOffset = origin, offset
	}
	g.lastM, g.lastOffset, g.peakOffset = now, offset, peak
	g.expiry = expiry
	be.PutUint64(out[8:16], ceiling)
	be.PutUint64(out[16:24], expiry)
	return ok
}

func (g *gate) respond(in *request, out *reply) {
	*out = reply{'I', 'X', 'A', '1', in[4]}
	if code := g.apply(in, out); code != ok {
		*g = gate{stopped: true}
		out[5] = code
	}
}

func serve(in io.Reader, out io.Writer) int {
	var g gate
	var req request
	var ans reply
	for {
		_, err := io.ReadFull(in, req[:])
		if err == io.EOF {
			return 0
		}
		if err != nil {
			return 1
		}
		g.respond(&req, &ans)
		// Write directly to stdout before reading the next record.
		if n, err := out.Write(ans[:]); err != nil || n != len(ans) {
			return 1
		}
	}
}

func main() {
	os.Exit(serve(os.Stdin, os.Stdout))
}
