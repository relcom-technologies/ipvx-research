// STREAM-019 drives local IXB2 paths with an explicit barrier after N batches.
// The controller models time and trusted permissions. There are no sockets.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	receiveBatch = batch19
	guard19      = 178_000_000
	timeout19    = 1_000_000
	small19      = 706561
)

type spec19 struct {
	Source byte   `json:"source"`
	Width  uint64 `json:"width"`
	Wait   uint64 `json:"wait_us"`
	Size   uint64 `json:"bytes"`
	Fault  string `json:"fault"`
}

type outcome19 struct {
	spec19
	Result    string `json:"result"`
	Scheduled uint64 `json:"scheduled_us"`
	Groups    uint64 `json:"groups"`
	Peak      uint64 `json:"peak"`
	Sent      uint64 `json:"sent"`
	Delivered uint64 `json:"delivered"`
	Replies   uint64 `json:"replies"`
	Accepted  uint64 `json:"accepted"`
	Stored    uint64 `json:"stored"`
	Confirmed uint64 `json:"confirmed"`
	Duplicate uint64 `json:"duplicate"`
	Switches  uint64 `json:"switches"`
	Cut       uint64 `json:"cut"`
	Discarded uint64 `json:"discarded"`
	Refusal   byte   `json:"refusal"`
	Renewals  uint64 `json:"renewals"`
	Digest    string `json:"digest"`
}

type path19 struct {
	*route19
	sender, transit, receiver *permit19
}

func pathFor19(c spec19, relay byte) (*path19, error) {
	r, err := makeRoute19(c.Source, relay, c.Size, 0)
	if err != nil {
		return nil, err
	}
	p := &path19{route19: r}
	for _, g := range []**permit19{&p.sender, &p.transit, &p.receiver} {
		*g, err = newPermit19(r.scope)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

type trial19 struct {
	outcome19
	seed            fileSeed
	expected        [32]byte
	sink            *Sink
	active, standby *path19
}

func (t *trial19) tick(us uint64) error {
	for _, p := range []*path19{t.active, t.standby} {
		if p == nil {
			continue
		}
		for _, g := range []*permit19{p.sender, p.transit, p.receiver} {
			if err := g.advance(us); err != nil {
				return err
			}
		}
	}
	t.Scheduled = us
	return nil
}

// Model one serialized bottleneck. Round each individual frame up to a
// whole microsecond. The guard reserves a full group even for a lost tail.
func cost19(start, end, total uint64) (us uint64) {
	frame := func(n uint64) uint64 { return ((wireMin+n)*8 + 249) / 250 }
	for off := start; off < end; off += Chunk {
		us += frame(min(Chunk, total-off))
		if off%batch19 == 0 {
			if off+batch19 >= total {
				us += frame(sha256.Size)
			} else {
				us += frame(0)
			}
		}
	}
	return us
}

func release19(g *permit19, raw []byte) error {
	if err := g.stage(raw); err != nil {
		return err
	}
	return g.emit(raw, 0)
}

func (t *trial19) prepare(end uint64) ([][]byte, error) {
	p := t.active
	var page [batch19]byte
	frames := make([][]byte, 0, t.Width*8)
	for first := t.Confirmed; first < end; first += batch19 {
		data := page[:min(batch19, end-first)]
		t.seed.fill(data, first)
		for pos := first; pos < first+uint64(len(data)); pos += Chunk {
			part := data[pos-first : min(pos-first+Chunk, uint64(len(data)))]
			raw, err := p.sealData(first, pos, part)
			if err != nil {
				return nil, err
			}
			if err = release19(p.sender, raw); err != nil {
				return nil, err
			}
			frames = append(frames, raw)
			t.Sent++
		}
	}
	return frames, nil
}

// The receiver gets only the checked frame, its own route and the sink.
// No generator input or sender-side progress is used to write the object.
func deliver19(p *path19, s *Sink, raw []byte) (ack []byte, n, repeat uint64, err error) {
	r, plain, err := p.receiveFrame(raw, 1)
	if err != nil {
		return nil, 0, 0, err
	}
	if err = release19(p.receiver, raw); err != nil {
		return nil, 0, 0, err
	}
	duplicate, err := s.Write(r.Offset, plain)
	if err != nil {
		return nil, 0, 0, err
	}
	n = uint64(len(plain))
	if duplicate {
		repeat = n
	}
	if r.Offset+Chunk != r.First+uint64(r.Count)*Chunk {
		return nil, n, repeat, nil
	}
	var digest []byte
	if r.Offset+n == p.total {
		sum, err := s.Finish()
		if err != nil {
			return nil, 0, 0, err
		}
		digest = sum[:]
	}
	ack, err = p.sealAck(r.First, digest)
	if err != nil {
		return nil, 0, 0, err
	}
	if err = release19(p.receiver, ack); err != nil {
		return nil, 0, 0, err
	}
	return ack, n, repeat, nil
}

// A refused relay output never reaches the receiver or changes paths.
// Loss abandons the original path including the held frame.
func (t *trial19) interrupt(raw []byte, remaining int, until uint64) error {
	p := t.active
	t.Cut = t.Confirmed
	t.Discarded = uint64(remaining)
	if t.Fault == "loss" {
		return t.change(until)
	}
	status, want := byte(2), revoked
	if t.Fault == "unavailable" {
		status, want = 1, unavailable
	}
	if p.transit.emit(raw, status) == nil || p.transit.reason() != want {
		return errors.New("expected terminal gate refusal")
	}
	if p.transit.emit(raw, 0) == nil || p.transit.stage(raw) == nil {
		return errors.New("closed queue resumed")
	}
	t.Refusal = want
	t.Result = t.Fault
	// Charge the abandoned tail on the unaffected standby clock.
	if err := t.standby.sender.advance(until); err != nil {
		return err
	}
	t.Scheduled = until
	t.Renewals = t.standby.sender.extensions()
	return nil
}

func (t *trial19) change(until uint64) error {
	if t.standby == nil || t.Confirmed%batch19 != 0 || t.Confirmed >= t.Size {
		return errors.New("no authorized alternate or unaligned offset")
	}
	t.Cut = t.Confirmed
	if until+timeout19 >= guard19 {
		t.Result = "guard"
		return t.tick(until)
	}
	t.active, t.standby = t.standby, nil
	if err := t.tick(until + timeout19); err != nil {
		return err
	}
	// Only the offset changes. Authorization, key material and expiry were
	// fixed at age zero. No primary counter or pending ACK is inherited.
	t.active.base = t.Confirmed
	t.Switches++
	return nil
}

func (t *trial19) accept(raw []byte) error {
	p := t.active
	r, plain, err := p.receiveFrame(raw, 2)
	if err != nil {
		return err
	}
	if err = release19(p.sender, raw); err != nil {
		return err
	}
	if r.First != t.Confirmed || r.Offset != min(t.Size, t.Confirmed+batch19) {
		return errors.New("unexpected ACK prefix")
	}
	if r.Offset == t.Size {
		if !bytes.Equal(plain, t.expected[:]) {
			return errors.New("final ACK digest")
		}
		t.Digest = hex.EncodeToString(plain)
	} else if len(plain) != 0 {
		return errors.New("early digest")
	}
	t.Accepted++
	t.Confirmed = r.Offset
	return nil
}

func (t *trial19) group() error {
	p := t.active
	start := t.Confirmed
	end := min(start+t.Width*batch19, t.Size)
	transitAt := t.Scheduled + cost19(start, end, t.Size)
	until := transitAt + t.Wait
	if until >= guard19 {
		t.Result = "guard"
		return nil
	}
	t.Groups++
	t.Peak = max(t.Peak, end-start)
	frames, err := t.prepare(end)
	if err != nil {
		return err
	}
	if err = t.tick(transitAt); err != nil {
		return err
	}
	interrupted := t.Switches == 0 && start <= t.Size/2 && t.Size/2 < end &&
		(t.Fault == "loss" || t.Fault == "revoked" || t.Fault == "unavailable")
	replies := make([][]byte, 0, t.Width)
	for i, raw := range frames {
		hop, err := p.forwardFrame(raw, 1)
		if err != nil {
			return err
		}
		if err = p.transit.stage(hop); err != nil {
			return err
		}
		if interrupted && i == 7 {
			return t.interrupt(hop, len(frames)-i, until)
		}
		if err = p.transit.emit(hop, 0); err != nil {
			return err
		}
		ack, _, repeat, err := deliver19(p, t.sink, hop)
		if err != nil {
			return err
		}
		t.Delivered++
		t.Duplicate += repeat
		if ack != nil {
			replies = append(replies, ack)
			t.Replies++
		}
	}
	if err = t.tick(until); err != nil {
		return err
	}
	for i, ack := range replies {
		hop, err := p.forwardFrame(ack, 2)
		if err != nil {
			return err
		}
		if err = p.transit.stage(hop); err != nil {
			return err
		}
		if t.Fault == "ack" && t.Switches == 0 && end == t.Size && i == len(replies)-1 {
			return t.change(until)
		}
		if err = p.transit.emit(hop, 0); err != nil {
			return err
		}
		if err = t.accept(hop); err != nil {
			return err
		}
	}
	if t.Confirmed != end {
		return errors.New("incomplete group")
	}
	if end == t.Size {
		t.Result = "complete"
	}
	return nil
}

func (c spec19) run(dir string) (o outcome19, err error) {
	if (c.Width != 1 && c.Width != 16 && c.Width != 32) || (c.Wait != 1000 && c.Wait != 25000) ||
		c.Size == 0 || c.Size > wireLimit {
		return o, errors.New("invalid parameters")
	}
	switch c.Fault {
	case "control", "ack":
	case "loss", "revoked", "unavailable":
		if c.Size < 2*batch19 {
			return o, errors.New("too short to interrupt")
		}
	default:
		return o, errors.New("invalid case")
	}
	t := trial19{outcome19: outcome19{spec19: c}}
	for i := range t.seed {
		t.seed[i] = byte(i)
	}
	t.expected = t.seed.digest(c.Size)
	if t.active, err = pathFor19(c, 3); err != nil {
		return o, err
	}
	if t.standby, err = pathFor19(c, 4); err != nil {
		return o, err
	}
	if t.active.scope == t.standby.scope {
		return o, errors.New("reused path scope")
	}
	name := filepath.Join(dir, "destination")
	if t.sink, err = NewSink(name, c.Size, t.expected); err != nil {
		return o, err
	}
	defer func() { err = errors.Join(err, t.sink.Close(), os.Remove(name)) }()
	for t.Result == "" {
		if err = t.group(); err != nil {
			return o, fmt.Errorf("batch at %d: %w", t.Confirmed, err)
		}
	}
	t.Stored = t.sink.Next()
	if t.Refusal == 0 {
		t.Renewals = t.active.sender.extensions()
	}
	if t.Result == "complete" && (t.Stored != t.Size || t.Confirmed != t.Size || t.Digest == "") {
		return o, errors.New("incomplete delivery")
	}
	return t.outcome19, nil
}
