package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The portable ledger omits the decisions and local outcome timestamps.
// SETTLED bounds the decision from above, before the driver asks for it.
type repairCall struct {
	Node                 int
	Before, Reply, After uint64
	Step                 struct {
		Op                string
		Lane, Kind, First int
	}
}

func (c *repairCall) UnmarshalJSON(raw []byte) error {
	var row []json.RawMessage
	if err := json.Unmarshal(raw, &row); err != nil {
		return err
	}
	fields := []any{&c.Node, &c.Step, &c.Before, &c.Reply, &c.After}
	if len(row) != len(fields) {
		return fmt.Errorf("wrong repair command length")
	}
	for i, field := range fields {
		if err := json.Unmarshal(row[i], field); err != nil {
			return err
		}
	}
	return nil
}

type repairTrial struct {
	noticeTrial
	Loss    string
	Queued  uint64 `json:"queued_us"`
	Settled uint64 `json:"settled_us"`
	Calls   []repairCall
}

func TestRepairReplay(t *testing.T) {
	dir := filepath.Join("..", "stream-005", "evidence")
	if root := os.Getenv("IPVX_INPUTS"); root != "" {
		if !filepath.IsAbs(root) {
			t.Fatal("IPVX_INPUTS must be absolute")
		}
		dir = filepath.Join(root, "experiments", "stream-005", "evidence")
	}
	seen := map[[32]byte]bool{}
	for i, label := range []string{"a", "b"} {
		source := i + 1
		paths := [][]int{{1, 3, 4, 7, 13, 19, 22, 2}, {1, 23, 24, 27, 33, 39, 42, 2}}
		if source == 2 {
			for _, p := range paths {
				slices.Reverse(p)
			}
		}
		for lane := range 2 {
			group := fmt.Sprintf("%s-%d", label, lane)
			var kit struct {
				Schema, Public string
				Source, Total  int
				Active         *int
				Paths          [][]int
				Trials         []repairTrial
			}
			raw, err := os.ReadFile(filepath.Join(dir, "inputs-"+group+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &kit); err != nil {
				t.Fatal(err)
			}
			if kit.Schema != "STREAM-005/replay/1" || kit.Source != source || kit.Public != replayIssuer ||
				kit.Total != 40961 || kit.Active == nil || *kit.Active != lane || len(kit.Trials) != 12 ||
				len(kit.Paths) != 2 || !slices.Equal(kit.Paths[0], paths[0]) || !slices.Equal(kit.Paths[1], paths[1]) {
				t.Fatal("wrong replay kit", group)
			}
			for j, c := range kit.Trials {
				hold := []string{"data", "ack"}[j/6]
				mode := []string{"keep", "data", "ack"}[j/2%3]
				loss := []string{"one", "both"}[j%2]
				name := fmt.Sprintf("%s-%s-%s-%s", group, hold, mode, loss)
				t.Run(name, func(t *testing.T) {
					if c.Active == nil || *c.Active != lane || c.Hold != hold || c.Loss != loss || c.Capture != name+"/control.pcap" {
						t.Fatal("misplaced repair trial")
					}
					c.replayRepair(t, source, paths, mode, seen)
				})
			}
		}
	}
	if len(seen) != 96 {
		t.Fatal("expected 48 independent OPEN pairs")
	}
}

func (c repairTrial) replayRepair(t *testing.T, source int, paths [][]int, mode string, seen map[[32]byte]bool) {
	t.Helper()
	base, _ := hex.DecodeString(replayCheckpoint)
	issuer, _ := hex.DecodeString(replayIssuer)
	initial, err := hex.DecodeString(c.Initial)
	if err != nil || len(initial) != noticeSize || hex.EncodeToString(initial) != c.Initial {
		t.Fatal("bad opening policy")
	}
	pair := [2][32]byte{[32]byte(initial[117:149]), [32]byte(initial[149:181])}
	gate, err := NewNoticeGate(source, pair, base, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gate.Install(initial); err != nil || got != "base" || !gate.Allowed() || gate.Revision() != 1 {
		t.Fatal("opening signature or permission")
	}
	for _, ctx := range pair {
		if seen[ctx] {
			t.Fatal("reused OPEN context")
		}
		seen[ctx] = true
	}
	lane := *c.Active
	path := paths[lane]
	holder := []int{7, 27}[lane]
	h := slices.Index(path, holder)
	workers := map[int]*NoticeGate{}
	for _, p := range paths {
		for _, n := range p {
			g := *gate
			workers[n] = &g
			_, present := c.Samples[n]
			_, installed := c.Installed[n]
			if !present || installed != (n != holder || c.Loss == "one") {
				t.Fatal("missing samples or unexpected installation", n)
			}
		}
	}
	if len(c.Samples) != 14 || len(c.Installed) != map[string]int{"one": 14, "both": 13}[c.Loss] {
		t.Fatal("worker count")
	}

	// Locate the single hold and validate the serial command clock. During
	// the repair only collect may address the holder, after SETTLED.
	start := -1
	var last uint64
	for j, call := range c.Calls {
		if workers[call.Node] == nil || call.Before < last || call.Reply < call.Before ||
			call.After < call.Reply || call.After >= c.Deadline {
			t.Fatal("worker or command time", j)
		}
		last = call.After
		if call.Step.Op == "hold" {
			if start >= 0 || call.Node != holder || call.Step.Lane != lane || call.Step.First != 16*Chunk ||
				call.Step.Kind != map[string]int{"data": 1, "ack": 2}[c.Hold] ||
				call.Before > c.Queued || c.Queued > call.Reply || last > c.Issued {
				t.Fatal("wrong queue")
			}
			start = j + 1
		}
	}
	if start < 0 || c.Issued > c.Ready || c.Ready > c.Settled || c.Settled-c.Issued > 500_000 {
		t.Fatal("issuance or settlement order")
	}
	calls := c.Calls[start:]
	take := func(n int, op string, lane, kind int) repairCall {
		t.Helper()
		if len(calls) == 0 || calls[0].Node != n || calls[0].Step.Op != op ||
			calls[0].Step.Lane != lane || calls[0].Step.Kind != kind || calls[0].Before < c.Ready {
			t.Fatal("wrong scheduled command", n, op)
		}
		call := calls[0]
		calls = calls[1:]
		return call
	}
	notices := c.repairSamples(t, path, h, pair[lane], mode == "keep" && c.Loss == "one")
	if len(notices[path[1]]) == 0 {
		t.Fatal("missing source transmission")
	}
	update := notices[path[1]][0].Raw[etherLen : etherLen+noticeSize]
	install := func(n int, lower, upper uint64) {
		t.Helper()
		local := workers[n]
		at := c.Installed[n]
		if got, err := local.Install(update); err != nil || got != mode || local.Revision() != 2 ||
			local.Allowed() != (mode == "keep") || at < lower || at > upper || at-c.Issued > 500_000 {
			t.Fatal("signed installation or time", n)
		}
		last = at
	}
	receive := func(from, n int, lower, upper uint64) {
		t.Helper()
		if len(notices[n]) == 0 {
			t.Fatal("missing notice", n)
		}
		s := notices[n][0]
		notices[n] = notices[n][1:]
		eth := wireEthernet(byte(from), byte(n))
		if s.US < max(lower, last) || s.US > upper || !bytes.Equal(s.Raw[:etherLen], eth[:]) ||
			!bytes.Equal(s.Raw[etherLen:etherLen+noticeSize], update) {
			t.Fatal("changed, late or misdirected notice", n)
		}
		if workers[n].Revision() == 2 {
			if n != path[h-1] || from != holder {
				t.Fatal("unexpected duplicate", n)
			}
			rejectNotice(t, workers[n], update)
			last = s.US
			return
		}
		install(n, s.US, upper)
	}

	origin := take(source, "install", 0, 0)
	install(source, origin.Before, origin.Reply)
	take(source, "announce", lane, 0)
	for i := 1; i < h; i++ {
		op, kind := "update", 0
		if i == h-1 {
			op, kind = "omit", 1
		}
		call := take(path[i], op, lane, kind)
		receive(path[i-1], path[i], call.Before, call.Reply)
	}
	take(source, "announce", 1-lane, 0)
	other := paths[1-lane]
	for i, n := range other[1:] {
		call := take(n, "update", 1-lane, 0)
		receive(other[i], n, call.Before, call.Reply)
	}
	var back repairCall
	for i := len(path) - 2; i > h; i-- {
		op := "back"
		if i == h+1 && c.Loss == "both" {
			op = "omit"
		}
		back = take(path[i], op, lane, 2)
		receive(path[i+1], path[i], back.Before, back.Reply)
	}
	collect := take(holder, "collect", 0, 0)
	if back.After > c.Settled || c.Settled > collect.Before || collect.After-c.Issued > 500_000 {
		t.Fatal("missing autonomous decision before collection")
	}
	window := repairWindow{queued: c.Queued}
	local := workers[holder]
	if window.release(local, c.Queued) {
		t.Fatal("opening permission released queued frames")
	}
	if c.Loss == "one" {
		receive(path[h+1], holder, back.Before, c.Settled)
		if window.release(local, c.Settled) != (mode == "keep") || window.expired {
			t.Fatal("late or wrong queue decision")
		}
		duplicate := take(path[h-1], "back", lane, 2)
		receive(holder, path[h-1], duplicate.Before, duplicate.Reply)
	} else if window.release(local, c.Settled) || !window.expired || local.Revision() != 1 || !local.Allowed() {
		t.Fatal("missing local expiry on the original permission")
	}
	for _, n := range slices.Sorted(maps.Keys(workers)) {
		probe := take(n, "probe", 0, 0)
		if probe.After-c.Issued > 500_000 || len(notices[n]) != 0 {
			t.Fatal("late challenge or extra update", n)
		}
		rejectNotice(t, workers[n], initial)
	}
}

// Check the held batch and its immediate successor hop. The full OPEN
// recovery, link MACs and endpoint decryption are checked by the Python audit.
func (c repairTrial) repairSamples(t *testing.T, path []int, h int, ctx [32]byte, released bool) map[int][]noticeSample {
	t.Helper()
	kind, count := byte(1), 8
	if c.Hold == "ack" {
		kind, count = 2, 1
		path = slices.Clone(path)
		slices.Reverse(path)
		h = len(path) - 1 - h
	}
	notices := map[int][]noticeSample{}
	queue := map[int][][]byte{}
	for n, samples := range c.Samples {
		var last uint64
		for _, s := range samples {
			if len(s.Raw) < 18 || s.US < last || s.US >= c.Deadline {
				t.Fatal("invalid ingress", n)
			}
			last = s.US
			if string(s.Raw[14:18]) == "IXR4" {
				if len(s.Raw) != etherLen+noticeSize+32 {
					t.Fatal("wrong notice size", n)
				}
				notices[n] = append(notices[n], s)
				continue
			}
			r, ok := wireRead(s.Raw, 40961)
			if !ok || s.US >= c.Issued && (!released || s.US < c.Settled) {
				t.Fatal("invalid or unauthorized bulk ingress", n)
			}
			if r.Kind != kind || r.First != 16*Chunk || n != path[h] && n != path[h+1] {
				continue
			}
			hop := slices.Index(path, n) - 1
			eth := wireEthernet(byte(path[hop]), byte(n))
			offset := uint64(24 * Chunk)
			if kind == 1 {
				offset = r.First + uint64(len(queue[n]))*Chunk
			}
			if !bytes.Equal(s.Raw[:etherLen], eth[:]) || r.Hop != byte(hop) || r.Count != 8 || r.Context != ctx ||
				r.Offset != offset || n == path[h] && s.US > c.Queued || n == path[h+1] && s.US < c.Settled {
				t.Fatal("wrong held record or forwarding time", n)
			}
			queue[n] = append(queue[n], s.Raw[sealedAt:len(s.Raw)-32])
		}
	}
	in, out := queue[path[h]], queue[path[h+1]]
	if len(in) != count || released && !slices.EqualFunc(in, out, bytes.Equal) || !released && len(out) != 0 {
		t.Fatal("held queue or forwarded ciphertext differs")
	}
	return notices
}
