// STREAM-005 exercises a missing forward notice and a possible reverse copy.
package main

import "bytes"

type repairState struct {
	window    repairWindow
	decision  string
	collected bool
	omitted   bool
}

// The fault is injected only at a neighbouring relay. An omitted forward
// copy may later be confirmed from the opposite direction, without looping.
func (w *policyWorker) repairNotice(s policyStep) string {
	demand(w.Profile == "STREAM-005" && w.Node > 2, "unexpected return path")
	demand(s.Kind == 2 || s.Op == "omit" && s.Kind == 1, "wrong notice direction")
	l := w.assigned(s.Lane)
	p := l.Ports[s.Kind-1]
	w.awaitFrame(l, p)
	raw := w.readRevision(l, p)
	if w.seen[l.ID] {
		demand(s.Op == "back" && w.repair.omitted && bytes.Equal(w.update, raw), "unexpected second notice")
		w.repair.omitted = false
		return "duplicate"
	}
	mode := w.install(raw)
	w.seen[l.ID] = true
	if s.Op == "back" {
		w.announce(l, l.Ports[0])
	} else {
		w.repair.omitted = s.Kind == 1
	}
	return mode
}

// The holding relay uses only its two local links and clock until it has
// discarded or forwarded the queue. No command supplies a loss indication.
func (w *policyWorker) settle() {
	demand(w.repair.decision == "" && len(w.held) > 0 && w.gate.Revision() == 1, "unexpected hold")
	l := w.Lanes[0]
	w.check(l)
	window := &w.repair.window
	p := w.wait(l.Ports, min(window.deadline(), l.until.Load()))
	w.check(l)
	if !window.live(w.now()) {
		w.expireQueue()
		return
	}
	demand(p == l.Ports[1], "expected reverse notice")
	raw := w.readRevision(l, p)
	if !window.live(w.now()) {
		w.expireQueue()
		return
	}

	// Stage the authenticated successor privately. No concurrent command
	// can see a partial transition or release on revision one's permission.
	next := *w.gate
	_, err := next.Install(raw)
	must(err)
	observed := w.now()
	if !window.live(observed) {
		w.expireQueue()
		return
	}
	notice, err := NoticeFrame(l.Ports[0].out, raw)
	must(err)
	if !window.live(w.now()) {
		w.expireQueue()
		return
	}
	w.write(l, l.Ports[0], notice)

	// Once a notice or any queued frame has left the worker, a clock
	// overrun cannot be reported as a clean loss of both notices.
	decision := "refused"
	if next.Allowed() {
		for _, frame := range w.held {
			must(Forward(frame, w.egress.out, w.egress.tx+1))
			w.check(l)
			if !window.release(&next, w.now()) {
				w.expireQueue()
				panic("deadline crossed during queue release")
			}
			must(w.egress.send(frame))
		}
		decision = "released"
	}
	settled := w.now()
	if !window.live(settled) {
		w.expireQueue()
		panic("deadline crossed after reverse notice")
	}
	*w.gate = next
	w.seen[l.ID] = true
	w.update = raw
	w.held = nil
	w.repair.decision = decision
	w.log.Events["observed"] = observed
	w.log.Events[decision] = settled
}

func (w *policyWorker) expireQueue() {
	demand(w.repair.window.expired, "premature queue expiry")
	w.held = nil
	w.repair.decision = "expired"
	w.log.Events["expired"] = w.now()
}
