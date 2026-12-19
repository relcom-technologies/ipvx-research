// STREAM-004 gates a batch crossing a signed policy update. One command
// executes at a time, so no policy swap can race the last check before I/O.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

type policyStep struct {
	Op, Raw      string
	Lane, Kind   int
	First, Until uint64
	Revision     uint64
}

type policyWorker struct {
	*actor
	gate            *NoticeGate
	initial, update []byte
	seen            [2]bool
	grantRevision   [2]uint64
	staleChecked    bool
	held            [][]byte
	egress          *Port
	outstanding     *lane
	repair          repairState
}

func exactHex(s string, size int) []byte {
	demand(len(s) == 2*size, "wrong encoded policy length")
	raw, err := hex.DecodeString(s)
	must(err)
	demand(hex.EncodeToString(raw) == s, "noncanonical policy encoding")
	return raw
}

func (a *actor) revocationTrial(d *json.Decoder) {
	demand(a.Total == 40961 && len(a.Pair) == 2, "wrong trial")
	pair := [2][32]byte{readKey(a.Pair[0]), readKey(a.Pair[1])}
	for _, l := range a.Lanes {
		demand(pair[l.ID] == l.ctx, "wrong OPEN context")
	}
	gate, err := NewNoticeGate(a.Source, pair, exactHex(a.Base, 80), exactHex(a.Public, 32))
	must(err)
	w := &policyWorker{actor: a, gate: gate, initial: exactHex(a.Initial, noticeSize)}
	base, err := gate.Install(w.initial)
	must(err)
	demand(base == "base" && gate.Revision() == 1 && gate.Allowed(), "invalid initial policy")
	fmt.Println("READY")
	out := json.NewEncoder(os.Stdout)
	for i := 0; i < 80; i++ {
		var s policyStep
		must(d.Decode(&s))
		demand((i == 0) == (s.Op == "start"), "out of order start")
		if i > 0 {
			for _, l := range w.Lanes {
				w.check(l)
			}
		}
		status := w.execute(s)
		must(out.Encode(map[string]any{
			"status": status, "us": w.now(), "revision": gate.Revision(), "bytes": w.log.Bytes,
		}))
		if w.Profile == "STREAM-005" && s.Op == "hold" && status == "ok" {
			// Complete the local wait and decision before decoding any more commands.
			w.settle()
			_, err := fmt.Println("SETTLED")
			must(err)
		}
		if s.Op == "finish" {
			return
		}
	}
	panic("too many stream commands")
}

func (w *policyWorker) assigned(id int) *lane {
	demand(id >= 0 && id < len(w.links) && w.links[id] != nil, "unassigned lane")
	return w.links[id]
}

func (w *policyWorker) permitted(l *lane) bool {
	w.check(l)
	return !w.repair.window.expired && w.gate.Allowed() &&
		(w.Profile != "STREAM-010" || w.grantRevision[l.ID] == w.gate.Revision())
}

// Keep the old deadline for IXR4 propagation. Even a keep decision leaves
// the old bulk grant unusable until the controller renews both directions.
func (w *policyWorker) stale() {
	demand(w.Profile == "STREAM-010" && w.gate.Revision() == 2, "wrong grant transition")
	for _, l := range w.Lanes {
		demand(w.seen[l.ID] && w.grantRevision[l.ID] == 1 && !w.permitted(l), "expected stale grant")
	}
}

func (w *policyWorker) regrant(s policyStep) {
	demand(w.staleChecked && s.Revision == 2 && w.gate.Allowed(), "invalid regrant")
	w.stale()
	// Validate the full set at one instant before publishing any extension.
	now := w.now()
	for _, l := range w.Lanes {
		demand(grantAllowed(l.until.Load(), now, s.Until), "invalid grant")
	}
	for _, l := range w.Lanes {
		l.until.Store(s.Until)
		w.grantRevision[l.ID] = s.Revision
	}
}

func (w *policyWorker) execute(s policyStep) string {
	demand(s.Revision == 0 || s.Op == "regrant", "unexpected grant revision")
	if w.repair.decision != "" && !w.repair.collected {
		demand(s.Op == "collect", "uncollected repair outcome")
		w.repair.collected = true
		return w.repair.decision
	}
	if w.repair.window.expired && s.Op != "probe" && s.Op != "finish" {
		return "denied"
	}
	switch s.Op {
	case "start":
		demand(w.gate.Revision() == 1, "wrong initial grant")
		for _, l := range w.Lanes {
			w.renew(renewal{ID: l.ID, Until: s.Until})
			w.grantRevision[l.ID] = 1
		}
		w.log.Start = w.now()
	case "stale":
		demand(!w.staleChecked, "repeated stale check")
		w.stale()
		w.staleChecked = true
		return "stale"
	case "regrant":
		w.regrant(s)
	case "send":
		demand(w.Node == w.Source, "not sender")
		l := w.assigned(s.Lane)
		if !w.permitted(l) {
			return "denied"
		}
		demand(w.outstanding == nil && s.First == w.log.Bytes, "sender frontier")
		w.transmit(l, s.First)
		w.outstanding = l
	case "receipt":
		l := w.assigned(s.Lane)
		demand(w.Node == w.Source && w.outstanding == l && s.First == w.log.Bytes, "wrong receipt")
		w.acceptACK(l, s.First)
		w.outstanding = nil
	case "deliver":
		demand(w.Node == 3-w.Source && w.sink.Next() == s.First, "receiver frontier")
		w.deliver(w.assigned(s.Lane), s.First)
	case "pass", "hold":
		demand(w.Node > 2 && len(w.held) == 0, "busy relay")
		w.transit(w.assigned(s.Lane), s)
		if s.Op == "hold" && w.Profile == "STREAM-005" {
			w.repair.window.queued = w.now()
			w.log.Events["queued"] = w.repair.window.queued
		}
	case "release":
		demand((w.Profile == "STREAM-004" || w.Profile == "STREAM-010") &&
			w.Node > 2 && len(w.held) != 0 && w.gate.Revision() == 2, "no pending decision")
		l := w.Lanes[0]
		if !w.permitted(l) {
			w.log.Events["refused"] = w.now()
			w.held = nil
			return "denied"
		}
		for _, frame := range w.held {
			w.forward(l, w.egress, frame)
		}
		w.held = nil
	case "install":
		demand(w.Node == w.Source, "wrong policy entry point")
		return w.install(exactHex(s.Raw, noticeSize))
	case "announce":
		l := w.assigned(s.Lane)
		demand(w.Node == w.Source && !w.seen[l.ID], "unexpected announcement")
		w.announce(l, l.Ports[0])
		w.seen[l.ID] = true
	case "update":
		return w.observe(w.assigned(s.Lane))
	case "omit", "back":
		return w.repairNotice(s)
	case "probe":
		if w.repair.window.expired {
			_, err := w.gate.Install(w.initial)
			demand(err != nil && w.gate.Revision() == 1 && !w.permitted(w.Lanes[0]), "revived queue")
			return "expired"
		}
		demand(w.gate.Revision() == 2 && (w.Profile != "STREAM-010" || w.staleChecked), "premature probe")
		before := w.gate.Allowed()
		_, err := w.gate.Install(w.initial)
		demand(err != nil && w.gate.Revision() == 2 && before == w.gate.Allowed(), "rollback")
		for _, l := range w.Lanes {
			demand(w.permitted(l) == before, "wrong permission")
		}
		if !before {
			return "denied"
		}
		return "allowed"
	case "finish":
		return w.finish()
	default:
		panic("unknown stream command")
	}
	return "ok"
}

func (w *policyWorker) install(raw []byte) string {
	mode, err := w.gate.Install(raw)
	must(err)
	w.log.Events["observed"] = w.now()
	demand(w.gate.Revision() == 2, "unexpected policy revision")
	w.update = bytes.Clone(raw)
	return mode
}

// The signed control update propagates even when it closes the bulk gate.
func (w *policyWorker) announce(l *lane, out *Port) {
	demand(w.gate.Revision() == 2, "no update")
	frame, err := NoticeFrame(out.out, w.update)
	must(err)
	if w.Profile == "STREAM-010" {
		must(out.sendChecked(frame, func() { w.check(l) }))
		return
	}
	w.write(l, out, frame)
}

func (w *policyWorker) readRevision(l *lane, p *Port) []byte {
	frame, err := p.receive(w.buf[:])
	must(err)
	w.check(l)
	raw, err := ReadNotice(p.in, frame)
	must(err)
	w.sample(Record{}, frame)
	return raw
}

func (w *policyWorker) observe(l *lane) string {
	demand(w.Node != w.Source && !w.seen[l.ID], "unexpected update")
	p := l.Ports[0]
	w.awaitFrame(l, p)
	raw := w.readRevision(l, p)
	w.seen[l.ID] = true
	if w.gate.Revision() == 2 {
		// The second route must deliver the identical signed projection.
		demand(w.Node == 3-w.Source && bytes.Equal(w.update, raw), "conflicting second path")
		return "duplicate"
	}
	mode := w.install(raw)
	if w.Node > 2 {
		w.announce(l, l.Ports[1])
	} else if w.Profile == "STREAM-005" {
		other := w.assigned(1 - l.ID)
		w.announce(other, other.Ports[0])
		w.seen[other.ID] = true
	}
	return mode
}

func (w *policyWorker) finish() string {
	if w.repair.window.expired {
		demand(w.Node > 2 && w.repair.collected && len(w.held) == 0 && w.gate.Revision() == 1, "invalid expiry")
		w.log.Status = "expired"
		w.save()
		return w.log.Status
	}
	demand(w.gate.Revision() == 2 && len(w.held) == 0, "incomplete policy exercise")
	for _, l := range w.Lanes {
		demand(w.seen[l.ID], "missing notice")
		if w.Profile == "STREAM-010" {
			demand(w.staleChecked && w.permitted(l) == w.gate.Allowed(), "incomplete grant transition")
		}
	}
	if w.sink != nil {
		must(w.sink.Close())
	}
	if w.Profile == "STREAM-005" && w.gate.Allowed() && w.Node <= 2 && w.log.Bytes < w.Total {
		w.log.Status = "incomplete"
		w.log.Digest = ""
	} else if w.gate.Allowed() {
		if w.Node <= 2 {
			demand(w.outstanding == nil && w.log.Bytes == w.Total && w.log.Digest == w.Hash, "incomplete endpoint")
		}
		w.log.Status = "complete"
	} else {
		demand(w.log.Bytes < w.Total, "withdrawal after completion")
		w.log.Status = "revoked"
		w.log.Digest = ""
	}
	w.save()
	return w.log.Status
}

func (w *policyWorker) awaitFrame(l *lane, p *Port) {
	w.check(l)
	due := min(w.now()+2_000_000, l.until.Load())
	demand(w.wait([]*Port{p}, due) == p && w.now() < due, "missing or late frame")
	w.check(l)
}

func (w *policyWorker) bounds(first uint64) (uint16, uint64) {
	demand(first < w.Total && first%batch == 0, "invalid batch offset")
	end := min(first+batch, w.Total)
	return uint16((end - first + Chunk - 1) / Chunk), end
}

// Check the local grant and policy at the point of use. The prior ingress
// decision on a queued frame never authorizes its subsequent forwarding.
func (w *policyWorker) bulkRead(l *lane, p *Port, want Record) []byte {
	if w.Profile == "STREAM-010" {
		demand(w.permitted(l), "bulk ingress denied")
	}
	w.awaitFrame(l, p)
	demand(w.permitted(l), "bulk ingress denied")
	r, raw := w.read(l, p, want.Kind, want.Hop)
	demand(r.Count == want.Count && r.First == want.First && r.Offset == want.Offset, "unexpected batch member")
	return raw
}

func (w *policyWorker) bulkWrite(l *lane, p *Port, raw []byte) {
	if w.Profile == "STREAM-010" {
		must(p.sendChecked(raw, func() { demand(w.permitted(l), "bulk egress denied") }))
		return
	}
	demand(w.permitted(l), "bulk egress denied")
	w.write(l, p, raw)
}

func (w *policyWorker) transmit(l *lane, first uint64) {
	p := l.Ports[0]
	count, end := w.bounds(first)
	var page [batch]byte
	data := page[:end-first]
	w.fillBatch(data, first)
	for at := first; at < end; at += Chunk {
		plain := data[at-first : min(at+Chunk, end)-first]
		r := Record{Kind: 1, Count: count, First: first, Offset: at, Context: l.ctx, Seq: p.tx + 1}
		raw, err := Seal(l.enc, p.out, r, plain, w.Total)
		must(err)
		w.bulkWrite(l, p, raw)
	}
}

func (w *policyWorker) acceptACK(l *lane, first uint64) {
	count, end := w.bounds(first)
	ack := Record{Kind: 2, Hop: 6, Count: count, First: first, Offset: end}
	raw := w.bulkRead(l, l.Ports[0], ack)
	body, err := Open(l.ack, raw)
	must(err)
	if end == w.Total {
		demand(bytes.Equal(body, w.checksum[:]), "wrong final digest")
	} else {
		demand(len(body) == 0, "unexpected partial digest")
	}
	demand(w.permitted(l), "receipt denied")
	w.log.Bytes = end
}

func (w *policyWorker) deliver(l *lane, first uint64) {
	p := l.Ports[0]
	count, end := w.bounds(first)
	for at := first; at < end; at += Chunk {
		r := Record{Kind: 1, Hop: 6, Count: count, First: first, Offset: at}
		raw := w.bulkRead(l, p, r)
		plain, err := Open(l.enc, raw)
		must(err)
		demand(w.permitted(l) && at == w.sink.Next(), "object write denied")
		duplicate, err := w.sink.Write(at, plain)
		must(err)
		demand(!duplicate, "duplicate object chunk")
		w.log.Bytes = w.sink.Next()
	}
	demand(w.log.Bytes == end, "incomplete batch")
	var body []byte
	if end == w.Total {
		demand(w.permitted(l), "object completion denied")
		sum, err := w.sink.Finish()
		must(err)
		body = sum[:]
		w.log.Digest = hex.EncodeToString(body)
	}
	ack := Record{Kind: 2, Count: count, First: first, Offset: end, Context: l.ctx, Seq: p.tx + 1}
	raw, err := Seal(l.ack, p.out, ack, body, w.Total)
	must(err)
	w.bulkWrite(l, p, raw)
}

func (w *policyWorker) transit(l *lane, s policyStep) {
	demand(s.Kind == 1 || s.Kind == 2, "wrong relay direction")
	count, end := w.bounds(s.First)
	in, out := l.Ports[0], l.Ports[1]
	r := Record{Kind: byte(s.Kind), Hop: byte(l.index - 1), Count: count, First: s.First, Offset: s.First}
	frames := count
	if s.Kind == 2 {
		in, out = out, in
		r.Hop, r.Offset = byte(6-l.index), end
		frames = 1
	}
	for range frames {
		raw := w.bulkRead(l, in, r)
		if s.Op == "hold" {
			w.held = append(w.held, bytes.Clone(raw))
			w.egress = out
		} else {
			w.forward(l, out, raw)
		}
		r.Offset += Chunk
	}
}

func (w *policyWorker) forward(l *lane, out *Port, raw []byte) {
	// A notice may have consumed the next link sequence during a hold.
	demand(w.permitted(l), "forwarding denied")
	must(Forward(raw, out.out, out.tx+1))
	w.bulkWrite(l, out, raw)
}
