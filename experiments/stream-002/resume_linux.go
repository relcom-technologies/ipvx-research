// STREAM-003 uses the same wire format and grants as STREAM-002.
package main

import "encoding/hex"

func (a *actor) inject(r Record) bool {
	switch a.Fault {
	case "final":
		return r.Kind == 2 && r.Offset == a.Total
	case "ack":
		return r.Kind == 2 && r.First == a.cut()
	case "", "prefix1", "prefix4", "prefix7":
		if r.Kind != 1 || r.First != a.cut() || r.Count != 8 {
			return false
		}
		prefix := map[string]uint64{"prefix1": 1, "prefix4": 4, "prefix7": 7}[a.Fault]
		return r.Offset == r.First+prefix*Chunk
	default:
		panic("unknown lab fault")
	}
}

func (a *actor) resumable() string {
	rx := NewReceiver(a.sink)
	backup := false
	var linger uint64
	for {
		due := linger
		if due == 0 {
			due = a.now() + 7000000
		}
		p := a.wait(a.ports, due)
		if p == nil {
			demand(linger != 0 && a.now() >= linger, "missing data")
			break
		}
		l := a.links[0]
		if p == a.links[1].Ports[0] {
			l = a.links[1]
		}
		r, raw := a.read(l, p, 1, 6)
		plain, err := Open(l.enc, raw)
		must(err)
		a.check(l)
		if l.ID == 1 && !backup {
			a.log.Events["switch_us"] = a.now()
			a.log.Events["frontier"] = a.sink.Next()
			a.log.Events["first"] = r.First
			backup = true
			// A partial retransmission must now complete. Do not treat
			// the original linger timeout as successful completion.
			linger = 0
		}
		ready, duplicate, err := rx.Accept(l.ID, r, plain)
		must(err)
		if duplicate {
			a.log.Duplicate++
		}
		if !ready {
			continue
		}
		a.log.Bytes = a.sink.Next()
		var body []byte
		if a.log.Bytes == a.Total {
			sum, err := a.sink.Finish()
			must(err)
			body = sum[:]
			a.log.Digest = hex.EncodeToString(body)
		}
		ack := Record{Kind: 2, Count: r.Count, First: r.First, Offset: a.log.Bytes, Seq: p.tx + 1, Context: l.ctx}
		out, err := Seal(l.ack, p.out, ack, body, a.Total)
		must(err)
		a.write(l, p, out)
		if a.log.Bytes == a.Total {
			if backup {
				break
			}
			linger = a.now() + 6000000
		}
	}
	must(a.sink.Close())
	return "received"
}
