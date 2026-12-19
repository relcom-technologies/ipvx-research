package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The replay kit contains no worker decisions. Verify the signed projections
// independently of the Python replay, which also checks OPENs and link MACs.
const (
	replayIssuer     = "843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e"
	replayCheckpoint = "0000000000000001edee57570a2a758dbc3bd55ca6cfee23bcd737093c004cb16d3552bfc1f94d46" +
		"1ab4a1ac79af450368f095077b88ef1eb7166acb8cb7d7f6069d5ff73649f6420000000077359400"
)

type noticeSample struct {
	US  uint64
	Raw []byte
}

type noticeTrial struct {
	Active                 *int
	Capture, Hold, Initial string
	Issued                 uint64         `json:"issued_us"`
	Ready                  uint64         `json:"ready_us"`
	Deadline               uint64         `json:"deadline_us"`
	Installed              map[int]uint64 `json:"installed_us"`
	Samples                map[int][]noticeSample
}

func TestNoticeReplay(t *testing.T) {
	dir := filepath.Join("..", "stream-004", "evidence")
	if root := os.Getenv("IPVX_INPUTS"); root != "" {
		if !filepath.IsAbs(root) {
			t.Fatal("IPVX_INPUTS must be absolute")
		}
		dir = filepath.Join(root, "experiments", "stream-004", "evidence")
	}
	seen := make(map[[32]byte]bool)
	for i, label := range []string{"a", "b"} {
		source := i + 1
		paths := [][]int{{1, 3, 4, 7, 13, 19, 22, 2}, {1, 23, 24, 27, 33, 39, 42, 2}}
		if source == 2 {
			for _, p := range paths {
				slices.Reverse(p)
			}
		}
		var kit struct {
			Schema, Public string
			Source, Total  int
			Paths          [][]int
			Trials         []noticeTrial
		}
		raw, err := os.ReadFile(filepath.Join(dir, "inputs-"+label+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &kit); err != nil {
			t.Fatal(err)
		}
		if kit.Schema != "STREAM-004/replay/1" || kit.Source != source || kit.Total != 40961 || kit.Public != replayIssuer ||
			len(kit.Paths) != 2 || !slices.Equal(kit.Paths[0], paths[0]) || !slices.Equal(kit.Paths[1], paths[1]) || len(kit.Trials) != 12 {
			t.Fatal("wrong replay kit", label)
		}
		for j, c := range kit.Trials {
			active := j / 6
			hold := []string{"data", "ack"}[j/3%2]
			mode := []string{"keep", "data", "ack"}[j%3]
			name := fmt.Sprintf("%s-%d-%s-%s", label, active, hold, mode)
			t.Run(name, func(t *testing.T) {
				if c.Active == nil || *c.Active != active || c.Hold != hold || c.Capture != name+"/control.pcap" {
					t.Fatal("misplaced trial")
				}
				c.replay(t, source, paths, mode, seen)
			})
		}
	}
}

func (c noticeTrial) replay(t *testing.T, source int, paths [][]int, mode string, seen map[[32]byte]bool) {
	t.Helper()
	base, _ := hex.DecodeString(replayCheckpoint)
	issuer, _ := hex.DecodeString(replayIssuer)
	initial, err := hex.DecodeString(c.Initial)
	if err != nil || len(initial) != noticeSize || hex.EncodeToString(initial) != c.Initial {
		t.Fatal("bad initial record")
	}
	pair := [2][32]byte{[32]byte(initial[117:149]), [32]byte(initial[149:181])}
	gate, err := NewNoticeGate(source, pair, base, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gate.Install(initial); err != nil || got != "base" || !gate.Allowed() || gate.Revision() != 1 {
		t.Fatal("initial signature or admission")
	}
	for _, ctx := range pair {
		if seen[ctx] {
			t.Fatal("reused OPEN context")
		}
		seen[ctx] = true
	}
	if len(c.Samples) != 14 || len(c.Installed) != 14 || c.Issued == 0 || c.Issued > c.Ready || c.Ready > c.Installed[source] {
		t.Fatal("worker set or issuance order")
	}
	workers := map[int]*NoticeGate{}
	notices := map[int][]noticeSample{}
	for n, samples := range c.Samples {
		local := *gate
		workers[n] = &local
		var last uint64
		for _, s := range samples {
			if len(s.Raw) < 18 || s.US < last || s.US >= c.Deadline {
				t.Fatal("invalid ingress", n)
			}
			last = s.US
			switch string(s.Raw[14:18]) {
			case "IXR4":
				if len(s.Raw) != 461 {
					t.Fatal("notice length", n)
				}
				notices[n] = append(notices[n], s)
			case "IXB2":
				if mode != "keep" && s.US >= c.Issued {
					t.Fatal("bulk after withdrawal", n)
				}
			default:
				t.Fatal("unknown ingress", n)
			}
		}
	}

	// The first forwarded copy supplies the source's locally installed
	// revision. Every subsequent hop must carry exactly those signed bytes.
	var update []byte
	install := func(n int, local *NoticeGate) {
		t.Helper()
		if local == nil {
			t.Fatal("missing worker", n)
		}
		if got, err := local.Install(update); err != nil || got != mode || local.Revision() != 2 || local.Allowed() != (mode == "keep") {
			t.Fatal("wrong signed transition", n, got, err)
		}
	}
	last := c.Installed[source]
	for lane, p := range paths {
		for hop, n := range p[1:] {
			if len(notices[n]) == 0 {
				t.Fatal("missing notice", n)
			}
			s := notices[n][0]
			notices[n] = notices[n][1:]
			eth := wireEthernet(byte(p[hop]), byte(n))
			if !bytes.Equal(s.Raw[:14], eth[:]) || s.US < last || s.US-c.Issued > 500000 {
				t.Fatal("wrong link or notice order", lane, n)
			}
			body := s.Raw[14:429]
			if update == nil {
				update = body
				install(source, workers[source])
			}
			if !bytes.Equal(update, body) {
				t.Fatal("changed projection", n)
			}
			local := workers[n]
			if local.Revision() == 2 {
				if lane != 1 || n != 3-source {
					t.Fatal("unexpected duplicate", n)
				}
				// Verify the second signature on a disposable copy. The actual
				// receiver must reject any attempt to apply the update twice.
				copyOfBase := *gate
				install(n, &copyOfBase)
				rejectNotice(t, local, body)
				last = s.US
				continue
			}
			install(n, local)
			last = c.Installed[n]
			if last < s.US || last >= c.Deadline || last-c.Issued > 500000 {
				t.Fatal("installation order or deadline", n)
			}
		}
	}
	for n, local := range workers {
		if local.Revision() != 2 || len(notices[n]) != 0 {
			t.Fatal("missing or extra notice", n)
		}
		rejectNotice(t, local, initial)
	}
}
