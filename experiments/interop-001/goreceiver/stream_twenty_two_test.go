//go:build stacklab

// STREAM-022 retains the STREAM-021 refresh protocol. A signed report
// ending at held is evidence only up to that event. A passive tap supplies
// wire bytes and a capture time, never an application receive time.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

func TestStreamTwentyTwo(t *testing.T) {
	streamTrials(t, "IPVX_STREAM22", true)
}

// A duplicate outage field could otherwise hide a conflicting observation.
// Check field names before decoding the typed values.
func fields22(raw []byte, fields ...string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	want := map[string]bool{}
	for _, name := range fields {
		want[name] = true
	}
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		var v json.RawMessage
		if err != nil || !ok || !want[name] || d.Decode(&v) != nil {
			return false
		}
		delete(want, name)
	}
	tok, err := d.Token()
	return err == nil && tok == json.Delim('}') && len(want) == 0 && json.Valid(raw)
}

func validOutage22(raw json.RawMessage, pids [43]uint64, end, held, death uint64) bool {
	var out map[string]int64
	if !fields22(raw, "leader", "worker", "leader_exit", "worker_exit", "armed_us", "signal_us", "leader_us", "worker_us") ||
		json.Unmarshal(raw, &out) != nil {
		return false
	}
	if out["leader"] <= 1 || out["worker"] <= 1 || out["leader"] > 4_194_304 || out["worker"] > 4_194_304 ||
		slices.Contains(pids[:], uint64(out["leader"])) ||
		uint64(out["worker"]) != pids[7] || out["leader_exit"] != -9 || out["worker_exit"] != -9 ||
		end == 0 || end > held || held == 0 {
		return false
	}
	last := held
	for _, field := range []string{"armed_us", "signal_us", "leader_us", "worker_us"} {
		if out[field] <= 0 || uint64(out[field]) < last {
			return false
		}
		last = uint64(out[field])
	}
	return last == death
}

func (r *stream21) control22(dir string, files map[string]string, death uint64, failed bool) uint64 {
	var setup struct {
		Schema string
		Frames int
		Stop   uint64  `json:"stop_us"`
		Count  int     `json:"distinct_pids"`
		Ready  []int64 `json:"ready_us"`
		Outage json.RawMessage
	}
	t := r.t
	raw := fiveRead(t, dir, "control.json", &setup, files)
	if !fields22(raw, "schema", "frames", "stop_us", "distinct_pids", "ready_us", "outage") ||
		setup.Schema != "STREAM-022/setup/1" || setup.Count != 42 || setup.Frames != len(r.tx) ||
		len(setup.Ready) != 42 || !slices.IsSorted(setup.Ready) || setup.Ready[0] < -2_000_000 || setup.Ready[41] >= 0 ||
		r.last < 4 || setup.Stop < start21(r.last)+1_100_000 || setup.Stop >= start21(r.last)+1_300_000 {
		t.Fatal("capture or shutdown scope")
	}
	for n := 1; n <= 42; n++ {
		if pid := r.workerPID[n]; pid != 0 && (pid == 1 || slices.Contains(r.workerPID[:n], pid)) {
			t.Fatal("worker PID", n)
		}
		if !(failed && n == 7) && r.stop[n].us < setup.Stop {
			t.Fatal("participant stopped early", n)
		}
	}
	if !failed {
		if !bytes.Equal(setup.Outage, []byte("null")) {
			t.Fatal("control outage field")
		}
		return 0
	}
	var relay struct {
		Node   int
		Status string
		End    uint64 `json:"end_us"`
	}
	fiveRead(t, dir, "node-7.json", &relay, files)
	if relay.Node != 7 || relay.Status != "held" || relay.End < r.ready[7].us ||
		!validOutage22(setup.Outage, r.workerPID, relay.End, r.closed[7].us, death) {
		t.Fatal("signed hold, worker identity or exit observations")
	}
	var sender struct {
		Node   int
		Events struct{ Attempt, Retry uint64 }
		Groups [][]json.RawMessage
	}
	fiveRead(t, dir, fmt.Sprintf("node-%d.json", r.src), &sender, files)
	attempt := sender.Events.Attempt
	if sender.Node != r.src || attempt < start21(3) || attempt > relay.End || death >= attempt+1_000_000 ||
		sender.Events.Retry < attempt+1_000_000 || sender.Events.Retry > r.closed[r.src].us {
		t.Fatal("exit observation outside original attempt")
	}
	// Each participant's renewals must overlap (checked by checkGrants).
	// Intersect the eight local intervals, but measure late bytes from
	// the *latest* primary expiry, even if some roles expired earlier.
	var begins, ends [43][2]uint64
	var latest uint64
	for slot, g := range r.grants {
		n, i := slot.node, slot.lane
		if begins[n][i] == 0 || begins[n][i] > g.at.us {
			begins[n][i] = g.at.us
		}
		ends[n][i] = max(ends[n][i], g.until)
		if i == 0 {
			latest = max(latest, g.until)
		}
	}
	var bounds [2][2]uint64
	for i, base := range []int{3, 23} {
		bounds[i][1] = r.closed[r.src].us
		for _, n := range meshPath(r.src, base, 0) {
			bounds[i][0] = max(bounds[i][0], begins[n][i])
			bounds[i][1] = min(bounds[i][1], ends[n][i])
		}
	}
	groups := make([][]uint64, len(sender.Groups))
	for i, raw := range sender.Groups {
		if len(raw) != 7 {
			t.Fatal("group fields", i)
		}
		for _, v := range raw {
			// Reject null even in positions where the integer zero is allowed.
			groups[i] = append(groups[i], number21(t, v))
		}
	}
	late, ok := late22(uint64(r.total), groups, attempt, sender.Events.Retry, latest, bounds)
	if !ok || (r.total == 1_000_000_000 && late == 0) {
		t.Fatal("sender groups or alternate coverage")
	}
	return late
}

// Count completed groups only. A replay of an interrupted group advances
// the cursor once. These offsets are a sender claim, not a byte capture.
func late22(size uint64, groups [][]uint64, attempt, retry, latest uint64, bounds [2][2]uint64) (uint64, bool) {
	const width = 32 * 10240
	cut := size / 2 / width * width
	var pos, lane, last, late uint64
	for _, g := range groups {
		if len(g) != 7 || pos >= size || g[0] != lane || g[1] != pos || g[2] != min(size, pos+width) ||
			g[3] < max(last, bounds[lane][0]) || g[4] < g[3] || max(g[4], g[6]) >= bounds[lane][1] {
			return 0, false
		}
		if pos == cut && lane == 0 {
			if g[3] != attempt || g[4] >= attempt+1_000_000 || g[5] != 0 || g[6] != 0 {
				return 0, false
			}
			lane, last = 1, g[4]
			continue
		}
		due := g[3] + 1_000_000
		if pos == cut {
			if g[3] != retry || retry < attempt+1_000_000 {
				return 0, false
			}
			due = attempt + 2_000_000
		} else if g[2] == size {
			due = g[3] + 5_000_000
		}
		if g[5] < g[4] || g[6] < g[5] || g[6] >= due {
			return 0, false
		}
		if lane == 1 && g[3] >= latest {
			late += g[2] - pos
		}
		pos, last = g[2], g[6]
	}
	return late, lane == 1 && pos == size
}

// A frame sent during the transition round can already be in flight when
// the log is sealed. Once a receive is absent, that directed link must have
// no further receives in the signed record.
type suffix22 map[fivePair]bool

func (s suffix22) accept(tx fiveEvent, received bool, held uint64) bool {
	pair := fivePair{tx.node, tx.peer}
	if received {
		return !s[pair]
	}
	if tx.peer != 7 || tx.us < first21 || held < first21 || (tx.us-first21)/step21 < (held-first21)/step21 {
		return false
	}
	s[pair] = true
	return true
}

func (r *stream21) split22(tapped []observation, unmatched map[string][]byte) {
	suffix := suffix22{}
	seq := map[fivePair]uint64{}
	for _, o := range tapped {
		hash := fiveHash(o.raw)
		tx := r.tx[hash]
		pair := fivePair{tx.node, tx.peer}
		// Tap order was checked against signed sender order in capture().
		// Handshakes do not consume link sequence numbers.
		if o.raw[20] >= 4 {
			seq[pair]++
		}
		received := unmatched[hash] == nil
		if !suffix.accept(tx, received, r.closed[7].us) {
			r.t.Fatal("receive gap outside terminal suffix", pair)
		}
		if received {
			continue
		}
		f, why := decode(o.raw, r.profile)
		if why != "" || f.kind != 4 || f.seq != seq[pair] || !bytes.Equal(f.srcMAC, mac(tx.node)) ||
			!bytes.Equal(f.dstMAC, mac(7)) {
			r.t.Fatal("unreceived frame binding", pair)
		}
		r.unreceived = append(r.unreceived, fiveHop{frame: f, tx: tx})
		// The shared fiveReplay consumes only frames with actual RX events.
		delete(r.tx, hash)
	}
}

func (r *stream21) verifySuffix22(death uint64) {
	// The paired replay has already authenticated the 52 handshakes.
	// Check the sender's envelope against this fixed view at TX time,
	// without advancing receive state or inserting events into the log.
	s := r.state
	s.local = nft(7)
	s.floors = nil
	sides := map[int]map[int]bool{}
	for _, h := range r.unreceived {
		s.test.Now = epoch + h.tx.us/1_000_000
		a, b, expiry, why := s.envelope(h.frame)
		if why != "" || s.valid(h.frame, expiry) != "" || s.member(h.sender, a, nil, 0) != "" ||
			s.member(s.local, b, nil, 0) != "" || !s.neighbors(h.sender, s.local) || s.path(h.frame) != "" {
			r.t.Fatal("unreceived announcement authentication or policy", why)
		}
		r.announcement(h)
		k := int((h.tx.us - first21) / step21)
		if sides[k] == nil {
			sides[k] = map[int]bool{}
		}
		if sides[k][h.tx.node] {
			r.t.Fatal("duplicate unreceived side", k)
		}
		sides[k][h.tx.node] = true
	}
	if death != 0 {
		for k := 0; k <= r.last; k++ {
			if start21(k) > death && (!sides[k][4] || !sides[k][13] || len(sides[k]) != 2) {
				r.t.Fatal("missing post-outage tap evidence", k)
			}
		}
	}
}

func TestStreamTwentyTwoPrefix(t *testing.T) {
	held := start21(4) + 500
	cases := []struct {
		from, to       int
		at             uint64
		received, want bool
	}{
		{4, 7, start21(3), true, true},
		{13, 7, start21(3), false, false},
		{7, 13, start21(4), false, false},
		{4, 7, held - 1, false, true},
		{13, 7, held - 1, true, true},
		{4, 7, start21(5), true, false},
		{4, 7, start21(5), false, true},
		{13, 7, start21(5), false, true},
	}
	s := suffix22{}
	for i, c := range cases {
		tx := fiveEvent{node: c.from, peer: c.to, us: c.at}
		if s.accept(tx, c.received, held) != c.want {
			t.Fatal("receive prefix", i)
		}
	}
}

func TestStreamTwentyTwoExits(t *testing.T) {
	good := map[string]int{"leader": 12, "worker": 35, "armed_us": 100, "signal_us": 101,
		"leader_exit": -9, "worker_exit": -9, "leader_us": 102, "worker_us": 103}
	pids := [43]uint64{3: 30, 7: 35}
	valid := func(data []byte) bool { return validOutage22(data, pids, 98, 99, 103) }
	raw := fiveJSON(good)
	if !valid(raw) || validOutage22(raw, pids, 100, 99, 103) || valid([]byte("null")) ||
		valid(append([]byte(`{"worker":35,`), raw[1:]...)) {
		t.Fatal("exit record scope")
	}
	for field, bad := range map[string]int{"leader": 35, "worker": 36, "armed_us": 98, "signal_us": 99,
		"leader_exit": 0, "worker_exit": -15, "leader_us": 104, "worker_us": 104} {
		saved := good[field]
		good[field] = bad
		if valid(fiveJSON(good)) {
			t.Fatal("accepted inconsistent field", field)
		}
		delete(good, field)
		if valid(fiveJSON(good)) {
			t.Fatal("accepted omission", field)
		}
		good[field] = saved
	}
}

func TestStreamTwentyTwoLate(t *testing.T) {
	const w = 32 * 10240
	const size = 2*w + 1
	groups := [][]uint64{
		{0, 0, w, 1, 2, 3, 4},
		{0, w, 2 * w, 5, 6, 0, 0},
		{1, w, 2 * w, 1_000_005, 1_000_006, 1_000_007, 1_000_008},
		{1, 2 * w, size, 1_000_009, 1_000_010, 1_000_011, 1_000_012},
	}
	check := func(expiry uint64) (uint64, bool) {
		return late22(size, groups, 5, 1_000_005, expiry, [2][2]uint64{{1, 100}, {2, 2_000_000}})
	}
	for expiry, want := range map[uint64]uint64{1_000_004: w + 1, 1_000_006: 1, 1_000_009: 1, 1_000_010: 0} {
		if got, ok := check(expiry); !ok || got != want {
			t.Fatal("late byte boundary", expiry)
		}
	}
	for i, bad := range map[int]uint64{0: 0, 1: w, 2: 2 * w, 3: 1, 4: 2_000_000, 5: 0, 6: 0} {
		old := groups[3][i]
		groups[3][i] = bad
		if _, ok := check(1_000_009); ok {
			t.Fatal("invalid group field", i)
		}
		groups[3][i] = old
	}
}
