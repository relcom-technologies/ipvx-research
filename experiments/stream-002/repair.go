package main

// STREAM-005 measures this interval on the holding worker's monotonic clock.
// A local timeout closes the queue even if its old grant remains valid.
type repairWindow struct {
	queued  uint64
	expired bool
}

func (r *repairWindow) deadline() uint64 { return r.queued + 250_000 }

func (r *repairWindow) live(at uint64) bool {
	if at < r.queued || at >= r.deadline() {
		r.expired = true
	}
	return !r.expired
}

func (r *repairWindow) release(g *NoticeGate, at uint64) bool {
	return r.live(at) && g.Revision() == 2 && g.Allowed()
}
