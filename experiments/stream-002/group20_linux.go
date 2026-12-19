// STREAM-020 keeps one IXB2 ACK per batch but sends up to 32 batches
// before reading any reply. The two paths are opened before the trial.
package main

import (
	"bytes"
	"encoding/hex"
	"time"
)

const group20 = 32 * batch

func (a *actor) capture20(first uint64) bool {
	cut := a.cut()
	return a.Total == 706561 || first == 0 || first+batch == cut || first == cut ||
		first == cut+group20-batch || first == cut+group20 || first == (a.Total-1)/batch*batch
}

func count20(first, total uint64) uint16 {
	return uint16(min(8, (total-first+Chunk-1)/Chunk))
}

// Each target is relative to the attempt's start, so an oversleep cannot
// shift later targets. There is no sleep after the last transmission.
func pace20(start, sent, size uint64) uint64 {
	if sent >= size || sent%(16*Chunk) != 0 || sent == 0 {
		return 0
	}
	return start + sent/(16*Chunk)*500
}

func (a *actor) send20(l *lane, first, start, due uint64, group []byte) uint64 {
	p := l.Ports[0]
	size := uint64(len(group))
	for i := uint64(0); i < size; i += Chunk {
		pos := first + i
		at := first + i/batch*batch
		r := Record{Kind: 1, Count: count20(at, a.Total), First: at, Offset: pos, Seq: p.tx + 1, Context: l.ctx}
		raw, err := Seal(l.enc, p.out, r, group[i:min(i+Chunk, size)], a.Total)
		must(err)
		must(p.sendChecked(raw, func() { a.checkSender(l, due) }))
		if target := pace20(start, i+Chunk, size); target != 0 {
			if now := a.now(); now < target {
				time.Sleep(time.Duration(target-now) * time.Microsecond)
			}
		}
	}
	return a.checkSender(l, due)
}

func (a *actor) readAck20(l *lane, first, due uint64) uint64 {
	r, raw := a.read(l, l.Ports[0], 2, 6)
	end := min(first+batch, a.Total)
	demand(r.First == first && r.Offset == end && r.Count == count20(first, a.Total), "group ACK order")
	plain, err := Open(l.ack, raw)
	must(err)
	if end == a.Total {
		demand(bytes.Equal(plain, a.checksum[:]), "group digest")
	} else {
		demand(len(plain) == 0, "early group digest")
	}
	return a.checkSender(l, due)
}

func retry20(lane int, first, cursor, end, total, now, due, recovery, until uint64) bool {
	return lane == 0 && cursor == first && end < total && now >= due && senderAllowed(now, recovery, until)
}

func (a *actor) source20() string {
	l := a.links[0]
	page := make([]byte, group20)
	for first := uint64(0); first < a.Total; first += group20 {
		end := min(first+group20, a.Total)
		start := a.now()
		due, recovery := ackDeadlines(start, end == a.Total)
		data := page[:end-first]
		for i := uint64(0); i < end-first; i += batch {
			a.fillBatch(data[i:min(i+batch, end-first)], first+i)
		}
		attempt := start
		for {
			// [lane, first, end, start, sent, first accepted ACK, last accepted ACK]
			row := [7]uint64{uint64(l.ID), first, end, attempt, a.send20(l, first, attempt, due, data)}
			cursor := first
			for cursor < end && a.wait(l.Ports, due) != nil {
				now := a.readAck20(l, cursor, due)
				if cursor == first {
					row[5] = now
					if attempt != start {
						a.log.Events["recovered"] = now
					}
				}
				row[6] = now
				cursor = min(cursor+batch, end)
				a.log.Bytes = cursor
			}
			a.log.Groups = append(a.log.Groups, row)
			if cursor == end {
				break
			}
			now := a.now()
			demand(!a.stop.Load() && retry20(l.ID, first, cursor, end, a.Total, now, due, recovery,
				a.links[1].until.Load()), "group receipt timeout")
			a.log.Events["attempt"] = start
			a.log.Events["retry"] = now
			a.log.Events["offset"] = first
			l, attempt, due = a.links[1], now, recovery
		}
	}
	return "sent"
}

// The stored frontier never retreats. The wire cursor may trail it by one
// group until each replayed byte has compared equal to the existing file.
type receiver20 struct {
	lane   int
	cursor uint64
}

func switch20(first, frontier, total uint64) bool {
	return first%group20 == 0 && first+group20 < total &&
		first <= frontier && frontier-first <= group20
}

func (s *receiver20) accept(sink *Sink, id int, r Record, plain []byte) (ready, duplicate bool) {
	demand(r.Kind == 1 && r.fits(len(plain), sink.total) && r.First%batch == 0 &&
		r.Count == count20(r.First, sink.total), "group DATA shape")
	if id != s.lane {
		demand(s.lane == 0 && id == 1 && r.Offset == r.First &&
			switch20(r.First, sink.Next(), sink.total), "group switch")
		s.lane, s.cursor = id, r.First
	}
	demand(r.Offset == s.cursor && r.First == s.cursor/batch*batch, "group DATA order")
	duplicate, err := sink.Write(r.Offset, plain)
	must(err)
	s.cursor += uint64(len(plain))
	return s.cursor == min(r.First+batch, sink.total), duplicate
}

func (a *actor) destination20() string {
	var s receiver20
	for s.cursor < a.Total {
		p := a.wait(a.ports, a.now()+7_000_000)
		demand(p != nil, "missing group DATA")
		l := a.links[0]
		if p == a.links[1].Ports[0] {
			l = a.links[1]
		}
		r, raw := a.read(l, p, 1, 6)
		plain, err := Open(l.enc, raw)
		must(err)
		a.check(l)
		if l.ID != s.lane {
			a.log.Events["switch_us"] = a.now()
			a.log.Events["frontier"] = a.sink.Next()
			a.log.Events["first"] = r.First
		}
		ready, duplicate := s.accept(a.sink, l.ID, r, plain)
		if duplicate {
			a.log.Duplicate++
		}
		if !ready {
			continue
		}
		a.log.Bytes = a.sink.Next()
		var body []byte
		if s.cursor == a.Total {
			sum, err := a.sink.Finish()
			must(err)
			body = sum[:]
			a.log.Digest = hex.EncodeToString(body)
		}
		ack := Record{Kind: 2, Count: r.Count, First: r.First, Offset: s.cursor, Seq: p.tx + 1, Context: l.ctx}
		out, err := Seal(l.ack, p.out, ack, body, a.Total)
		must(err)
		must(p.sendChecked(out, func() { a.check(l) }))
	}
	must(a.sink.Close())
	return "received"
}

// Only node 7 knows the fault. Count all discarded ingress records before
// reporting held. During ACK loss continue forwarding DATA in parallel.
type discard20 struct {
	count uint64
}

func (d *discard20) take(mode string, cut uint64, r Record) (drop, done bool) {
	switch mode {
	case "prefix7":
		if d.count == 0 && !(r.Kind == 1 && r.First == cut && r.Offset == cut+7*Chunk) {
			return false, false
		}
		i := d.count + 7
		demand(r.Kind == 1 && i < 256 && r.Count == 8 && r.First == cut+i/8*batch &&
			r.Offset == cut+i*Chunk, "group DATA hold order")
		d.count++
		return true, i == 255
	case "ackgroup":
		if r.Kind == 1 || (d.count == 0 && r.First != cut) {
			return false, false
		}
		demand(r.Kind == 2 && d.count < 32 && r.Count == 8 && r.First == cut+d.count*batch &&
			r.Offset == r.First+batch, "group ACK hold order")
		d.count++
		return true, d.count == 32
	}
	return false, false
}

func (a *actor) relay20() string {
	l := a.Lanes[0]
	var discarded discard20
	for {
		p := a.wait(a.ports, 190_000_000)
		if p == nil {
			demand(a.stop.Load() && discarded.count == 0, "group relay stopped during hold or expired")
			return "stopped"
		}
		kind, hop, out := byte(1), byte(l.index-1), l.Ports[1]
		if p == out {
			kind, hop, out = 2, byte(6-l.index), l.Ports[0]
		}
		r, raw := a.read(l, p, kind, hop)
		if drop, done := discarded.take(a.Fault, a.cut(), r); drop {
			if discarded.count == 1 {
				a.log.Events["hold"] = a.now()
			}
			if done {
				a.log.Events["held"] = a.now()
				return "held"
			}
			continue
		}
		must(Forward(raw, out.out, out.tx+1))
		must(out.sendChecked(raw, func() { a.check(l) }))
	}
}
