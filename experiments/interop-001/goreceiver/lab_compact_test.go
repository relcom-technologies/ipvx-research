//go:build stacklab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type compactBill struct {
	Hash     string `json:"pcap_sha256"`
	Trace    string `json:"trace_sha256"`
	Frames   int
	Observed int
	Estimate int
	Encoded  int
	Contexts int
	Octets   struct{ Control, Setup, Data, Receipts, Denied int }
}

// Run after the complete transcript checks. Keep setup and control frames
// full, along with the final denied probe. No actual compact transmission.
func checkCompact(t *testing.T, name string, r liveReport, profile []byte, data []observation) {
	t.Helper()
	var bills map[string]compactBill
	buf, err := os.ReadFile(filepath.Join("..", "..", "compact-001", "window.json"))
	if err != nil || json.Unmarshal(buf, &bills) != nil || len(bills) != 20 {
		t.Fatal("accounting table", err)
	}
	if data[len(data)-1].us-data[0].us >= 300000000 {
		t.Fatal("expired context")
	}
	type key struct {
		link [12]byte
		tag  id
	}
	cache := map[key]compactContext{}
	var b compactBill
	b.Hash, b.Frames = r.Hash, len(data)
	trace := sha256.New()
	trace.Write([]byte("IPvX/COMPACT-001/pcap\x00"))
	for i, o := range data {
		raw := o.raw
		body := raw[14:]
		b.Observed += len(raw)
		switch {
		case raw[20] <= 4:
			b.Octets.Control += len(raw)
		case !r.Early && i == len(data)-1:
			b.Octets.Denied += len(raw)
		default:
			f, code := decode(raw, profile)
			if code != "" {
				t.Fatal(code)
			}
			next := contextFor(f)
			k := key{[12]byte(raw), next.key}
			if c, ok := cache[k]; ok {
				body = c.pack(f)
				if !bytes.Equal(c.expand(body), raw[14:]) {
					t.Fatal("compact reconstruction", i)
				}
				b.Encoded++
				if f.kind == 5 {
					b.Octets.Data += 14 + len(body)
				} else {
					b.Octets.Receipts += 14 + len(body)
				}
			} else {
				if len(cache) >= 64 {
					t.Fatal("context capacity")
				}
				cache[k] = next
				b.Octets.Setup += len(raw)
			}
		}
		b.Estimate += 14 + len(body)
		trace.Write(add16(nil, 14+len(body)))
		trace.Write(raw[:14])
		trace.Write(body)
	}
	b.Contexts, b.Trace = len(cache), hx(trace.Sum(nil))
	if b != bills[name] {
		t.Fatalf("accounting mismatch %+v expected %+v", b, bills[name])
	}
}

func TestEthernetCompactAdmission(t *testing.T) {
	a := ready(t)
	sender, relay := a[1], a[3]
	sender.start(8193)
	packet := func(pos int) ([]byte, *frame) {
		q := sender.take(sender.emitPart(pos, 1)["ticket"].(uint64))
		f, code := decode(q.raw, relay.view.profile)
		if code != "" || q.peer != 3 {
			t.Fatal("source")
		}
		return q.raw, f
	}
	initial, first := packet(0)
	if action, code := relay.view.receive(initial); code != "" || action != "FORWARD" {
		t.Fatal("setup", code)
	}
	c := contextFor(first)
	next, second := packet(128)
	record := c.pack(second)
	restore := func(b []byte) []byte { return append(bytes.Clone(next[:14]), c.expand(b)...) }
	rejectLab(t, malformed, func() { restore(record[:331]) })
	rejectLab(t, "PACKET_TOO_LARGE", func() { restore(append(bytes.Clone(record), make([]byte, 600)...)) })
	bad := bytes.Clone(record)
	bad[4] ^= 1
	rejectLab(t, "PROFILE_MISMATCH", func() { restore(bad) })
	for _, off := range []int{44, 156, 188, len(record) - 65, len(record) - 1} {
		bad = bytes.Clone(record)
		bad[off] ^= 1
		if _, code := relay.view.receive(restore(bad)); code != auth {
			t.Fatal("changed compact data", off, code)
		}
	}
	full := restore(record)
	if !bytes.Equal(full, next) {
		t.Fatal("nonidentical expansion")
	}
	if action, code := relay.view.receive(full); code != "" || action != "FORWARD" {
		t.Fatal("admission", code)
	}
	if _, code := relay.view.receive(full); code != "SESSION_REPLAY" {
		t.Fatal("replay", code)
	}
}
