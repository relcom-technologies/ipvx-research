//go:build stacklab

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type silentInput struct {
	Source                int
	Mode, Capture, SHA256 string
	Receiver              []int
	Anchor                uint64   `json:"anchor_us"`
	Observed              []uint64 `json:"observed_us"`
	Picked                []uint64 `json:"picked_us"`
	Sent                  []uint64 `json:"sent_us"`
	End                   []uint64 `json:"end_us"`
	Killed                uint64   `json:"kill_confirmed_us"`
	Timeout               uint64   `json:"timeout_us"`
}

// Only the stable registry is used. All candidates have seven hops, one
// edge per directed pair and one session per adjacency. After cost, node
// order therefore breaks every remaining tie.
func (m *meshReplay) cheapestSilent(src int, prices map[[2]byte]int, avoid string) (string, int) {
	best, cost := "", 0
	for key, route := range m.routes {
		if route == nil || len(key) != 8 || int(key[0]) != src || int(key[7]) != 3-src ||
			strings.ContainsAny(key[1:7], avoid) {
			continue
		}
		sum := 0
		for i := range 7 {
			price := prices[[2]byte{key[i], key[i+1]}]
			if price <= 0 {
				m.t.Fatal("unknown directed edge")
			}
			sum += price
		}
		if best == "" || sum < cost || sum == cost && key < best {
			best, cost = key, sum
		}
	}
	return best, cost
}

func (m *meshReplay) silentSchedule(d silentInput, prices map[[2]byte]int) {
	t := m.t
	t.Helper()
	primary, cost := m.cheapestSilent(d.Source, prices, "")
	if cost != 7 {
		t.Fatal("primary cost", cost)
	}
	backup, cost := m.cheapestSilent(d.Source, prices, primary[1:7])
	if cost != 14 {
		t.Fatal("disjoint cost", cost)
	}
	reverse := func(path string) string {
		p := []byte(path)
		slices.Reverse(p)
		return string(p)
	}
	paths := []string{primary, reverse(primary), primary}
	if d.Mode == "receipt" {
		paths = append(paths, reverse(primary))
	}
	lost := len(paths) - 1
	paths = append(paths, backup, reverse(backup), backup, reverse(backup))
	n := len(paths)
	if len(d.Picked) != n || len(d.Sent) != n || len(d.End) != n {
		t.Fatal("packet clock count")
	}
	const second = 1_000_000
	off, prior := m.pos, m.us[m.pos-1]
	for i, path := range paths {
		at, tx, end := d.Picked[i], d.Sent[i], d.End[i]
		tap := m.data[off].us - d.Anchor
		if prior > at || at > tx || tx > tap || end > 120*second {
			t.Fatal("send order", i)
		}
		f, why := decode(m.data[off].raw, m.views[d.Source].profile)
		route := m.routes[path]
		if why != "" || len(f.path) != 8 || route == nil || route.session != f.session ||
			f.issued != epoch+at/second || f.expires != f.issued+60 {
			t.Fatal("selection or packet time", i, why)
		}
		for j, node := range f.path {
			if node != nft(uint64(path[j])) {
				t.Fatal("wrong ranked path", i, j)
			}
		}
		hops := 7
		if i == lost {
			hops = strings.IndexByte(path, 7)
		}
		if hops <= 0 || off+hops > len(m.us) || m.us[off+hops-1] > end {
			t.Fatal("packet end", i)
		}
		off += hops
		if i == lost {
			deadline := d.Sent[2] + second
			if prior > d.Killed || d.Killed > at || m.us[off-1] > deadline || deadline > end || end > d.Timeout {
				t.Fatal("relay stop or early timeout")
			}
			prior = d.Timeout
			continue
		}
		if i == lost+1 && tap > d.Sent[2]+1_500_000 {
			t.Fatal("late backup transmission")
		}
		prior = end
	}
	confirmed := d.End[lost+2]
	if off != len(m.data) || d.End[1] > d.Sent[0]+second || d.Mode == "receipt" && d.End[2] > d.Sent[2]+second ||
		confirmed > d.Sent[2]+2*second || prior > d.Sent[n-2]+second || prior >= confirmed+2*second ||
		prior >= m.us[156]+5*second {
		t.Fatal("receipt deadline, hold or route lifetime")
	}
	// No carrier or registry changes are supplied. Require every candidate
	// to stay live through the last receipt, including the silent route.
	for key, route := range m.routes {
		if len(key) == 8 {
			s := *m.views[int(key[0])]
			s.test.Now = epoch + prior/second
			if code := s.valid(route, s.sessions[route.session].Expiry); code != "" {
				t.Fatal("candidate expired during trial", code)
			}
		}
	}
}

func TestEthernetSilentInputs(t *testing.T) {
	root := os.Getenv("IPVX_INPUTS")
	if root == "" {
		root = "../../.."
	} else if !filepath.IsAbs(root) {
		t.Fatal("IPVX_INPUTS must be absolute")
	}
	const fixture = "experiments/route-003/evidence/inputs.json"
	const digest = "fbe2dc3d2bd3ee7a168e704b246acdf2a93e6e6f5262144048760e0a32e55ecd"
	var base struct {
		Checkpoint string
		Edges      []struct {
			Source, Destination byte
			Cost                int
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, fixture))
	hash := sha256.Sum256(raw)
	if err != nil || hx(hash[:]) != digest || json.Unmarshal(raw, &base) != nil {
		t.Fatal("registry fixture", err)
	}
	point := unhex(base.Checkpoint)
	cp := checkpoint{Number: u64(point), Block: hx(point[8:40]), Root: hx(point[40:72]), Timestamp: u64(point[72:])}
	prices := map[[2]byte]int{}
	for _, e := range base.Edges {
		prices[[2]byte{e.Source, e.Destination}] = e.Cost
	}

	dir := filepath.Join(root, "experiments", "route-004", "evidence")
	var inputs struct {
		Schema, Fixture string
		Digest          string `json:"fixture_sha256"`
		Trials          []silentInput
	}
	raw, err = os.ReadFile(filepath.Join(dir, "inputs.json"))
	if err != nil || json.Unmarshal(raw, &inputs) != nil || inputs.Schema != "ROUTE-004/replay/1" ||
		inputs.Fixture != fixture || inputs.Digest != digest || len(inputs.Trials) != 4 {
		t.Fatal("silent inputs", err)
	}
	seen := map[id]bool{}
	for i, name := range []string{"a-data", "b-data", "a-receipt", "b-receipt"} {
		t.Run(name, func(t *testing.T) {
			d := inputs.Trials[i]
			b, err := hex.DecodeString(d.SHA256)
			if d.Source != i%2+1 || d.Mode != name[2:] || d.Capture != name+"/transfer.pcap" ||
				err != nil || len(b) != sha256.Size || hx(b) != d.SHA256 {
				t.Fatal("unexpected capture identity")
			}
			count := 292 + 3*14
			if d.Mode == "data" {
				count += slices.Index(meshPath(d.Source, 3, 0), 7)
			} else {
				count += 7 + slices.Index(meshPath(3-d.Source, 3, 0), 7)
			}
			if d.Anchor == 0 || len(d.Observed) != count || len(d.Receiver) != count {
				t.Fatal("observation count")
			}
			data := readObservations(t, filepath.Join(dir, name, "transfer.pcap"), d.SHA256, count)
			rows := make([][]int, count)
			for j, o := range data {
				stamp := o.us - d.Anchor
				if o.us < d.Anchor || stamp > d.Observed[j] || d.Observed[j] > 120_000_000 ||
					j > 0 && (stamp < d.Observed[j-1] || d.Observed[j] <= d.Observed[j-1]) {
					t.Fatal("tap time", j)
				}
				rows[j] = []int{int(o.raw[11]), d.Receiver[j], len(o.raw)}
			}
			m := meshReplay{t: t, data: data, frames: rows, us: d.Observed, seen: seen}
			m.setup(cp)
			m.connect()
			m.advertise()
			m.silentSchedule(d, prices)
			m.silentTransfer(d.Source, d.Mode)
			if m.pos != count {
				t.Fatal("unused frames")
			}
		})
	}
}
