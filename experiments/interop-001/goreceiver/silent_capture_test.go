//go:build stacklab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Replay only the observed prefix. The public test key lets us inspect what
// the destination would have opened, without fabricating a delivery there.
func (m *meshReplay) silentPrefix(kind byte, path []int, msg id) []byte {
	t := m.t
	t.Helper()
	stop := slices.Index(path, 7)
	if stop <= 0 || stop >= len(path)-1 || m.routes[meshKey(path)] == nil {
		t.Fatal("invalid loss path", path)
	}
	var first *frame
	for i := range stop {
		f := m.next(kind)
		if int(f.hop[40]) != i || len(f.path) != len(path) {
			t.Fatal("unexpected hop before loss", m.pos)
		}
		if i == 0 {
			first = f
			for j, n := range path {
				if f.path[j] != nft(uint64(n)) {
					t.Fatal("changed path beyond loss", m.pos, j)
				}
			}
			m.fresh(id(f.b[272:]))
			m.fresh(id(f.enc))
		} else if !bytes.Equal(first.immutable, f.immutable) {
			t.Fatal("changed immutable bytes", m.pos)
		}
	}
	dst := m.views[path[len(path)-1]]
	plain, code := dst.open(first)
	if code != "" || id(first.b[240:]) != msg || dst.content(first, plain) != "" {
		t.Fatal("invalid payload before loss", m.pos, code)
	}
	return plain
}

func (m *meshReplay) silentTransfer(src int, loss string) {
	t := m.t
	t.Helper()
	s := m.views[src]
	for j := range 3 {
		msg := meshID("message", src, j)
		body := make([]byte, 208)
		for i := range body {
			body[i] = byte((i + 17*src + 11*j) % 251)
		}
		sum := sha256.Sum256(body)
		// Keep the same request outstanding until a complete reverse chain
		// authenticates its receipt. A lost receipt cannot close the request.
		s.outbox = []sent{{Source: uint64(src), Destination: uint64(3 - src), Message: hx(msg[:]), Hash: hx(sum[:])}}
		if j == 1 {
			path := meshPath(src, 3, 0)
			if loss == "data" {
				if !bytes.Equal(m.silentPrefix(5, path, msg), body) {
					t.Fatal("lost DATA plaintext")
				}
			} else {
				if !bytes.Equal(m.packet(5, path, msg), body) {
					t.Fatal("DATA before receipt loss")
				}
				receipt := m.silentPrefix(6, meshPath(3-src, 3, 0), msg)
				if len(receipt) != 138 || receipt[96] != 1 {
					t.Fatal("lost receipt phase")
				}
			}
		}
		base := 23
		if j == 0 {
			base = 3
		}
		if !bytes.Equal(m.packet(5, meshPath(src, base, 0), msg), body) {
			t.Fatal("DATA plaintext", j)
		}
		receipt := m.packet(6, meshPath(3-src, base, 0), msg)
		if len(receipt) != 138 || receipt[96] != 1 {
			t.Fatal("expected phase-one receipt", j)
		}
		s.outbox = nil
	}
}

func TestSilentMeshCapture(t *testing.T) {
	cp := checkpoint{Number: 1, Timestamp: epoch,
		Block: "edee57570a2a758dbc3bd55ca6cfee23bcd737093c004cb16d3552bfc1f94d46",
		Root:  "1ab4a1ac79af450368f095077b88ef1eb7166acb8cb7d7f6069d5ff73649f642"}
	seen := map[id]bool{}
	for _, loss := range []string{"data", "receipt"} {
		for i, direction := range []string{"a", "b"} {
			name := direction + "-" + loss
			t.Run(name, func(t *testing.T) {
				src := i + 1
				count := 52*3 + 136 + 3*14
				if loss == "data" {
					count += slices.Index(meshPath(src, 3, 0), 7)
				} else {
					count += 7 + slices.Index(meshPath(3-src, 3, 0), 7)
				}
				dir := filepath.Join("..", "..", "route-004", "evidence", name)
				var report struct {
					Source, Frames, Octets int
					SHA256                 string
					Decisions              string `json:"decisions_sha256"`
				}
				raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
				if err != nil || json.Unmarshal(raw, &report) != nil || report.Source != src || report.Frames != count {
					t.Fatal("mesh report", err)
				}
				if b, err := hex.DecodeString(report.SHA256); err != nil || len(b) != sha256.Size || report.SHA256 != hx(b) {
					t.Fatal("invalid capture digest")
				}
				var ledger struct {
					Source              int
					Checkpoint, Profile string
					Frames              [][]int
					Observed            []uint64 `json:"observed_us"`
					Anchor              uint64   `json:"anchor_us"`
				}
				raw, err = os.ReadFile(filepath.Join(dir, "decisions.json"))
				sum := sha256.Sum256(raw)
				profile := sha256.Sum256([]byte(meshDomain + "profile"))
				if err != nil || hx(sum[:]) != report.Decisions || json.Unmarshal(raw, &ledger) != nil ||
					ledger.Source != src || ledger.Checkpoint != hx(cp.bytes()) || ledger.Profile != hx(profile[:]) ||
					len(ledger.Frames) != count || len(ledger.Observed) != count || ledger.Anchor == 0 {
					t.Fatal("mesh decisions", err)
				}
				data := readObservations(t, filepath.Join(dir, "transfer.pcap"), report.SHA256, count)
				total := 0
				for i, row := range ledger.Frames {
					stamp := data[i].us - ledger.Anchor
					if len(row) != 3 || data[i].us < ledger.Anchor || stamp > ledger.Observed[i] ||
						i > 0 && (stamp < ledger.Observed[i-1] || ledger.Observed[i] <= ledger.Observed[i-1]) {
						t.Fatal("frame ledger or tap time", i+1)
					}
					total += len(data[i].raw)
				}
				if total != report.Octets {
					t.Fatal("capture octets")
				}
				m := meshReplay{t: t, data: data, frames: ledger.Frames, us: ledger.Observed, seen: seen}
				m.setup(cp)
				m.connect()
				m.advertise()
				m.silentTransfer(src, loss)
				if m.pos != count {
					t.Fatal("unused capture frames")
				}
			})
		}
	}
}
