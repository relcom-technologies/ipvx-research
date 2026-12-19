// STREAM-014 exercises the local file ports with synthetic keys and clocks.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func fileDir(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := os.Chmod(".", 0700); err != nil {
		t.Fatal(err)
	}
}

func fileCommand(t *testing.T, value reply) fields {
	t.Helper()
	data, err := json.Marshal(value)
	var m fields
	if err != nil || json.Unmarshal(data, &m) != nil {
		t.Fatal("bad test command")
	}
	return m
}

func fileInit(t *testing.T, source int, data []byte, peers ...int) fields {
	t.Helper()
	var lanes []reply
	for i, peer := range peers {
		key := func(n int) string { return strings.Repeat(fmt.Sprintf("%02x", 10*i+n), 32) }
		lanes = append(lanes, reply{"peer": peer, "until": 4_000_000, "context": key(1),
			"ack": key(2), "data": key(3), "read": key(4), "send": key(5)})
	}
	return fileCommand(t, reply{"op": "init", "source": source, "total": len(data),
		"sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "lanes": lanes})
}

func fileSender(t *testing.T, data []byte) *session {
	t.Helper()
	fileDir(t)
	if err := os.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
	var s session
	if err := s.init(fileInit(t, 1, data, 23, 3), "file-send"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.input.file.Close() })
	return &s
}

func TestFileSendAndRetry(t *testing.T) {
	data := bytes.Repeat([]byte{0xff, 0, 9, 10, 42}, receiveBatch/5+1)
	s := fileSender(t, data)
	if len(s.input.sums) != 2 {
		t.Fatal("missing batch hash")
	}
	const start = 10
	for i, at := range []uint64{start, start + 1_000_000, start + 1_000_020} {
		if i == 1 {
			s.now = at
			if _, err := s.timeout(); err != nil {
				t.Fatal(err)
			}
		}
		laneID := min(i, 1)
		l := &s.lanes[laneID]
		expectedSeq := l.sent + 1
		var output bytes.Buffer
		if err := s.submitBatch(&output, func() uint64 { return at }); err != nil {
			t.Fatal(err)
		}
		var batch struct {
			Op                  string
			Lane                int
			First, At, Deadline uint64
			Frames              []string
		}
		first := uint64(0)
		if i == 2 {
			first = receiveBatch
		}
		end := min(first+receiveBatch, s.total)
		count := (end - first + Chunk - 1) / Chunk
		if json.Unmarshal(output.Bytes(), &batch) != nil || batch.Op != "batch" || batch.At != at ||
			batch.Lane != laneID || batch.First != first || len(batch.Frames) != int(count) ||
			batch.Deadline != []uint64{start + 1_000_000, start + 2_000_000, at + 5_000_000}[i] ||
			l.out.To != []byte{23, 3}[laneID] {
			t.Fatal("wrong batch metadata", i)
		}
		for j, encoded := range batch.Frames {
			raw, err := hex.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			r, err := Check(raw, l.out, l.context, 1, 0, expectedSeq+uint64(j), s.total)
			offset := first + uint64(j)*Chunk
			if err != nil || r.Offset != offset || r.First != first || uint64(r.Count) != count {
				t.Fatal("wrong frame", err)
			}
			plain, err := Open(l.data, raw)
			if err != nil || !bytes.Equal(plain, data[offset:min(offset+Chunk, end)]) {
				t.Fatal("changed user bytes", err)
			}
		}
		if i == 0 {
			continue
		} // Lose the first ACK and read the complete batch again.
		var body []byte
		if end == s.total {
			body = s.digest[:]
		}
		ack := Record{Kind: 2, Hop: 6, First: first, Count: uint16(count), Offset: end, Seq: l.received + 1, Context: l.context}
		raw, err := Seal(l.ack, l.in, ack, body, s.total)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ack(fileCommand(t, reply{"op": "ack", "lane": laneID, "frame": hex.EncodeToString(raw)})); err != nil {
			t.Fatal(err)
		}
	}
	if s.first != s.total || s.waiting {
		t.Fatal("missing final digest ACK")
	}
}

func TestFileReceive(t *testing.T) {
	fileDir(t)
	data := []byte{0xab}
	m := fileInit(t, 2, data, 23, 3)
	var s session
	if err := s.init(m, "file-receive"); err != nil {
		t.Fatal(err)
	}
	defer s.rx.sink.Close()
	if !s.receive7 || s.lanes[0].in.From != 23 || s.lanes[1].in.From != 3 {
		t.Fatal("wrong receiver setup")
	}
	for id := 0; id < 2; id++ {
		l := &s.lanes[id]
		raw, err := Seal(l.data, l.in, Record{Kind: 1, Hop: 6, Count: 1, Seq: 1, Context: l.context}, data, s.total)
		if err != nil {
			t.Fatal(err)
		}
		cmd := fileCommand(t, reply{"op": "data", "lane": id, "frames": []string{hex.EncodeToString(raw)}})
		var out bytes.Buffer
		done, err := s.receiveEvent(cmd, func() uint64 { return 100 }, &out)
		if err != nil || done != (id == 1) || l.sent != 1 || s.lingerUntil != 7_000_100 {
			t.Fatal("file ACK", id, err)
		}
		var result struct {
			Matches int
			Ack     string
		}
		if json.NewDecoder(&out).Decode(&result) != nil || result.Matches != id || result.Ack == "" {
			t.Fatal("expected ACK for the complete file")
		}
	}
	got, err := os.ReadFile("received")
	if err != nil || !bytes.Equal(data, got) {
		t.Fatal("unexpected received file", err)
	}
	if err := new(session).init(m, "file-receive"); err == nil {
		t.Fatal("overwrote prior receiver output")
	}
}

func TestFileInitRejected(t *testing.T) {
	fileDir(t)
	data := []byte("file")
	if err := os.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"file-send", "file-receive"} {
		source := 1
		if mode == "file-receive" {
			source = 2
		}
		reject := func(m fields) {
			t.Helper()
			if err := new(session).init(m, mode); err == nil {
				t.Fatalf("%s accepted bad init", mode)
			}
		}
		reject(fileInit(t, 3-source, data, 3, 23))
		reject(fileInit(t, source, data, 3, 3))
		reject(fileInit(t, source, data, 22, 23))
		reject(fileInit(t, source, data, 23))
		for _, bad := range []struct{ name, value string }{
			{"op", "\"start\""}, {"seed", "\"000102030405060708090a0b0c0d0e0f\""}, {"path", "\"input\""},
			{"total", "0"}, {"total", "-1"}, {"total", "1000000001"}, {"total", "4.0"}, {"total", "true"},
			{"sha256", "\"" + strings.Repeat("AF", 32) + "\""}, {"sha256", "\"ff\""},
		} {
			m := fileInit(t, source, data, 3, 23)
			m[bad.name] = json.RawMessage(bad.value)
			reject(m)
		}
		if err := os.Chmod(".", 0755); err != nil {
			t.Fatal(err)
		}
		reject(fileInit(t, source, data, 3, 23))
		if err := os.Chmod(".", 0700); err != nil {
			t.Fatal(err)
		}
	}
	// A formerly fixed fixture must not start accepting swapped peers.
	if new(session).init(fileInit(t, 2, make([]byte, 40_961), 23, 3), "auto7") == nil {
		t.Fatal("changed legacy peer order")
	}
}

func TestFileSourceRejected(t *testing.T) {
	data := []byte("test")
	for _, reason := range []string{"missing", "directory", "link", "public", "length", "digest"} {
		t.Run(reason, func(t *testing.T) {
			fileDir(t)
			var err error
			switch reason {
			case "missing":
			case "directory":
				err = os.Mkdir("input", 0700)
			case "link":
				if err = os.WriteFile("data", data, 0600); err == nil {
					err = os.Symlink("data", "input")
				}
			case "public":
				if err = os.WriteFile("input", data, 0600); err == nil {
					err = os.Chmod("input", 0644)
				}
			case "length":
				err = os.WriteFile("input", append(data, 0), 0600)
			case "digest":
				err = os.WriteFile("input", []byte("best"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if new(session).init(fileInit(t, 1, data, 3, 23), "file-send") == nil {
				t.Fatal("expected rejection before ready")
			}
		})
	}
}

func TestFileChangesAfterReady(t *testing.T) {
	for _, reason := range []string{"changed", "truncated", "appended", "replaced", "retry"} {
		t.Run(reason, func(t *testing.T) {
			data := make([]byte, receiveBatch+1)
			s := fileSender(t, data)
			if reason == "retry" {
				if err := s.submitBatch(io.Discard, func() uint64 { return 10 }); err != nil {
					t.Fatal(err)
				}
				s.now = s.deadline
				if _, err := s.timeout(); err != nil {
					t.Fatal(err)
				}
			}
			switch reason {
			case "changed", "retry":
				data[receiveBatch-1]++
			case "truncated":
				data = data[:receiveBatch]
			case "appended":
				data = append(data, 1)
			case "replaced":
				if err := os.Rename("input", "previous"); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile("input", data, 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			before := *s
			if err := s.submitBatch(&out, func() uint64 { return s.now + 1 }); err == nil || out.Len() != 0 || *s != before {
				t.Fatal("emitted unverified data or advanced the sequence")
			}
		})
	}
}

func TestFileSendDeadline(t *testing.T) {
	for _, boundary := range []string{"deadline", "grant"} {
		for _, sample := range []int{2, 3} {
			t.Run(fmt.Sprintf("%s/check%d", boundary, sample), func(t *testing.T) {
				s := fileSender(t, make([]byte, receiveBatch+1))
				cutoff := uint64(1_000_010)
				if boundary == "grant" {
					cutoff = 100
					s.lanes[0].until = cutoff
				}
				calls := 0
				now := func() uint64 {
					calls++
					if calls >= sample {
						return cutoff
					}
					return 10
				}
				before := *s
				var out bytes.Buffer
				if err := s.submitBatch(&out, now); err == nil || calls != sample || out.Len() != 0 || *s != before {
					t.Fatal("bounds crossed during read or serialization")
				}
			})
		}
	}
}
