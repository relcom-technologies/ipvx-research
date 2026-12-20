// STREAM-017 uses private files and explicit microsecond commands. No wall clock.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

const windowEnd = 8_000_000

func windowFields(t *testing.T, data reply) fields {
	t.Helper()
	raw, err := json.Marshal(data)
	var m fields
	if err != nil || json.Unmarshal(raw, &m) != nil {
		t.Fatal("bad test command")
	}
	return m
}

func windowConfig(source int, data []byte) reply {
	lanes := []reply{}
	for _, peer := range []int{23, 3} {
		key := func(k int) string { return strings.Repeat(fmt.Sprintf("%02x", peer+k), 32) }
		lanes = append(lanes, reply{"peer": peer, "until": 4_000_000, "context": key(1),
			"ack": key(2), "data": key(3), "read": key(4), "send": key(5)})
	}
	return reply{"op": "init", "source": source, "total": len(data), "lanes": lanes,
		"sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "hard_until": windowEnd}
}

func windowDir(t *testing.T, data []byte) {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := os.Chmod(".", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
}

func windowPort(t *testing.T, source int, data []byte) *session {
	t.Helper()
	windowDir(t, data)
	s := new(session)
	mode := []string{"", "window-send", "window-receive"}[source]
	if err := s.init(windowFields(t, windowConfig(source, data)), mode); err != nil {
		t.Fatal(err)
	}
	if s.receive7 != (source == 2) || s.renewSend || s.hardUntil != windowEnd {
		t.Fatal("wrong role")
	}
	t.Cleanup(func() {
		if s.rx != nil {
			s.rx.sink.Close()
		} else {
			s.input.file.Close()
		}
	})
	return s
}

func windowStep(t *testing.T, s *session, cmd reply) reply {
	t.Helper()
	out, err := s.step(windowFields(t, cmd))
	if err != nil {
		t.Fatalf("%v: %v", cmd["op"], err)
	}
	return out
}

func windowStop(t *testing.T, s *session, cmd reply) {
	t.Helper()
	if out, err := s.step(windowFields(t, cmd)); err == nil || out != nil {
		t.Fatalf("expected STOP on %v", cmd["op"])
	}
}

func windowExtend(t *testing.T, s *session, lane int) {
	t.Helper()
	for _, at := range []int{2_000_000, 4_000_000} {
		out := windowStep(t, s, reply{"op": "grant", "lane": lane, "now": at, "until": at + 4_000_000})
		if out["granted"] != true || len(out) != 1 {
			t.Fatal("missing synchronous grant")
		}
	}
}

func TestWindowConfiguration(t *testing.T) {
	data := make([]byte, 43_520)
	windowDir(t, data)
	for source, mode := range map[int]string{1: "window-send", 2: "window-receive"} {
		reject := func(config reply, mode string) {
			t.Helper()
			if new(session).init(windowFields(t, config), mode) == nil {
				t.Fatal("accepted invalid init in", mode)
			}
		}
		for _, bad := range []any{0, -1, true, "8000000", json.RawMessage("8000000.0"), 190_000_001} {
			cfg := windowConfig(source, data)
			cfg["hard_until"] = bad
			reject(cfg, mode)
		}
		cfg := windowConfig(source, data)
		delete(cfg, "hard_until")
		reject(cfg, mode)
		cfg["hard_until"] = 4_000_000
		for i := range 2 {
			lane := cfg["lanes"].([]reply)[i]
			lane["until"] = 4_000_001
			reject(cfg, mode)
			lane["until"] = 4_000_000
		}
		cfg["seed"] = strings.Repeat("00", 16)
		reject(cfg, mode)
	}
	for _, mode := range []string{"file-send", "renew-send", "file-receive", "receive7", "auto7"} {
		source := 2
		if mode == "file-send" || mode == "renew-send" {
			source = 1
		}
		if new(session).init(windowFields(t, windowConfig(source, data)), mode) == nil {
			t.Fatal("ceiling leaked to", mode)
		}
	}
	for _, cap := range []int{1, 4_000_000, 190_000_000} {
		cfg := windowConfig(1, data)
		cfg["hard_until"] = cap
		for _, l := range cfg["lanes"].([]reply) {
			l["until"] = min(cap, 4_000_000)
		}
		s := new(session)
		if err := s.init(windowFields(t, cfg), "window-send"); err != nil {
			t.Fatal(cap, err)
		}
		out := windowStep(t, s, reply{"op": "send", "now": 0})
		if out["lane"] != 0 || len(out["frames"].([]string)) != 8 || len(out) != 2 {
			t.Fatal("wrong synchronous batch")
		}
		s.input.file.Close()
	}
}

func TestWindowGrantLimits(t *testing.T) {
	for source := 1; source <= 2; source++ {
		for lane := range 2 {
			for _, cmd := range []reply{
				{"op": "grant", "lane": lane, "now": 4_000_000, "until": windowEnd + 1},
				{"op": "grant", "lane": lane, "now": 4_000_000, "until": windowEnd, "hard_until": windowEnd + 1},
				{"op": "grant", "lane": lane, "now": 6_000_000, "until": windowEnd},
				{"op": "grant", "lane": lane, "now": 1_999_999, "until": 6_200_000},
				{"op": "grant", "lane": lane, "now": 2_000_000, "until": 6_500_001},
			} {
				t.Run(fmt.Sprintf("source%d/lane%d", source, lane), func(t *testing.T) {
					s := windowPort(t, source, []byte{7})
					windowStep(t, s, reply{"op": "grant", "lane": lane, "now": 2_000_000, "until": 6_000_000})
					windowStop(t, s, cmd)
					if s.lanes[lane].until != 6_000_000 {
						t.Fatal("grant changed")
					}
				})
			}
		}
	}
}

func TestWindowRetryAck(t *testing.T) {
	for _, at := range []int{windowEnd - 1, windowEnd, windowEnd + 1} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			s := windowPort(t, 1, []byte("file"))
			windowStep(t, s, reply{"op": "send", "now": 2_000_000})
			windowExtend(t, s, 1)
			if windowStep(t, s, reply{"op": "timeout", "now": 7_000_000})["lane"] != 1 {
				t.Fatal("no retry")
			}
			out := windowStep(t, s, reply{"op": "send", "now": 7_000_001})
			if out["lane"] != 1 || s.deadline != 9_000_000 {
				t.Fatal("wrong retry")
			}
			l := &s.lanes[1]
			raw, err := Seal(l.ack, l.in, Record{Kind: 2, Hop: 6, Count: 1, Seq: 1, Offset: s.total, Context: l.context}, s.digest[:], s.total)
			if err != nil {
				t.Fatal(err)
			}
			cmd := reply{"op": "ack", "now": at, "lane": 1, "frame": fmt.Sprintf("%x", raw)}
			if at >= windowEnd {
				windowStop(t, s, cmd)
				if s.first != 0 || l.received != 0 {
					t.Fatal("late ACK consumed")
				}
				return
			}
			accepted := windowStep(t, s, cmd)
			if accepted["digest"] != fmt.Sprintf("%x", s.digest) || accepted["end"] != s.total {
				t.Fatal("failed digest")
			}
			if windowStep(t, s, reply{"op": "finish", "now": windowEnd})["done"] != true {
				t.Fatal("no finish")
			}
		})
	}
}

func TestWindowReceiver(t *testing.T) {
	for _, op := range []string{"retry", "expired", "finish"} {
		t.Run(op, func(t *testing.T) {
			data := bytes.Repeat([]byte{7}, 2*Chunk)
			s := windowPort(t, 2, data)
			command := func(id, at int) reply {
				l := &s.lanes[id]
				var frames []string
				for i := range 2 {
					r := Record{Kind: 1, Hop: 6, Count: 2, Seq: uint64(i + 1), Offset: uint64(i * Chunk), Context: l.context}
					raw, err := Seal(l.data, l.in, r, data[i*Chunk:(i+1)*Chunk], s.total)
					if err != nil {
						t.Fatal(err)
					}
					frames = append(frames, fmt.Sprintf("%x", raw))
				}
				return reply{"op": "data", "lane": id, "frames": frames, "now": at}
			}
			first := windowStep(t, s, command(0, 2_000_000))
			if first["ack"] == "" || first["matches"] != 0 || s.lingerUntil != 9_000_000 {
				t.Fatal("initial ACK")
			}
			windowExtend(t, s, 1)
			if op == "expired" {
				windowStop(t, s, command(1, windowEnd))
				if s.lanes[1].received != 0 || s.lanes[1].sent != 0 {
					t.Fatal("late DATA or ACK")
				}
				return
			}
			if op == "retry" {
				out := windowStep(t, s, command(1, windowEnd-1))
				if out["ack"] == "" || out["matches"] != 2 {
					t.Fatal("comparison")
				}
			}
			if windowStep(t, s, reply{"op": "finish", "now": windowEnd})["done"] != true {
				t.Fatal("finish")
			}
			if got, err := os.ReadFile("received"); err != nil || !bytes.Equal(got, data) {
				t.Fatal("bad received bytes")
			}
		})
	}
}

func TestWindowSenderStop(t *testing.T) {
	for _, reason := range []string{"send", "tamper", "timeout", "start"} {
		t.Run(reason, func(t *testing.T) {
			s := windowPort(t, 1, []byte("file"))
			if reason == "start" {
				windowStop(t, s, reply{"op": "start", "now": 0})
				return
			}
			if reason != "send" {
				windowStep(t, s, reply{"op": "send", "now": 2_000_000})
			}
			lane := 1
			if reason == "send" {
				lane = 0
			}
			windowExtend(t, s, lane)
			if reason == "timeout" {
				windowStop(t, s, reply{"op": "timeout", "now": windowEnd})
				return
			}
			at := windowEnd
			if reason == "tamper" {
				windowStep(t, s, reply{"op": "timeout", "now": 7_000_000})
				if err := os.WriteFile("input", []byte("edit"), 0600); err != nil {
					t.Fatal(err)
				}
				at--
			}
			windowStop(t, s, reply{"op": "send", "now": at})
			if s.lanes[lane].sent != 0 {
				t.Fatal("emitted invalid batch")
			}
		})
	}
}
