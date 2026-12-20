package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type trace struct {
	Sender string   `json:"sender"`
	Relay  string   `json:"relay"`
	Size   int      `json:"bytes"`
	Digest string   `json:"sha256"`
	Frames []string `json:"frames"`
}

var languages = []string{"go", "python"}
var lengths = []int{1, 128, 568}

func actors(t *testing.T, r *request) map[int]*state {
	t.Helper()
	nodes := map[int]*state{}
	for n := 1; n <= 3; n++ {
		s, err := r.prepare(trial{Receiver: uint64(n), Assumptions: json.RawMessage("{}")})
		if err != nil {
			t.Fatal(err)
		}
		s.outbox = nil
		nodes[n] = s
	}
	return nodes
}

func parse(t *testing.T, s *state, raw []byte) *frame {
	t.Helper()
	f, code := decode(raw, s.profile)
	if code != "" {
		t.Fatal(code)
	}
	return f
}

func delivered(t *testing.T, s *state, raw []byte) (*frame, []byte) {
	t.Helper()
	check(t, s, raw, "DELIVER", "")
	f := parse(t, s, raw)
	// Reopen only after the actual receive decision for the test application.
	plain, code := s.open(f)
	if code != "" {
		t.Fatal(code)
	}
	return f, plain
}

func receipt(msg, hash id) []byte {
	src := nft(1)
	b := append(bytes.Clone(src[:]), msg[:]...)
	b = append(b, hash[:]...)
	b = append(b, 2, 0, 0, 0, 0, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, 32)
	h := sha256.Sum256(hash[:])
	b = append(b, h[:]...)
	return append(b, hash[:]...)
}

func remember(s *state, msg, hash id) {
	s.outbox = []sent{{Source: 1, Destination: 2, Message: hex.EncodeToString(msg[:]), Hash: hex.EncodeToString(hash[:])}}
}

func audit(t *testing.T, r *request, rows []trace) {
	t.Helper()
	if len(rows) != 12 {
		t.Fatal("matrix size")
	}
	packets, messages := map[id]bool{}, map[id]bool{}
	index := 0
	for _, sender := range languages {
		for _, router := range languages {
			for _, n := range lengths {
				row := rows[index]
				index++
				if row.Sender != sender || row.Relay != router || row.Size != n || len(row.Frames) != 4 {
					t.Fatal("matrix entry", index)
				}
				nodes := actors(t, r)
				raw := make([][]byte, 4)
				for i, line := range row.Frames {
					v, err := hex.DecodeString(line)
					if err != nil || len(v) > 1514 {
						t.Fatal("frame size or encoding")
					}
					raw[i] = v
				}
				for i := range 2 {
					check(t, nodes[3], raw[2*i], "FORWARD", "")
					first := parse(t, nodes[3], raw[2*i])
					last := parse(t, nodes[3], raw[2*i+1])
					if first.kind != byte(5+i) || first.kind != last.kind || first.seq != 1 || last.seq != 1 ||
						!bytes.Equal(first.immutable, last.immutable) {
						t.Fatal("transit binding")
					}
					key := id(first.b[272:])
					if packets[key] {
						t.Fatal("reused packet")
					}
					packets[key] = true
				}
				data, p := delivered(t, nodes[2], raw[1])
				msg, hash := id(data.b[240:]), sha256.Sum256(p)
				if messages[msg] || len(p) != n || hex.EncodeToString(hash[:]) != row.Digest {
					t.Fatal("request binding")
				}
				messages[msg] = true
				remember(nodes[1], msg, hash)
				_, ack := delivered(t, nodes[1], raw[3])
				if !bytes.Equal(ack, receipt(msg, hash)) {
					t.Fatal("receipt mismatch")
				}
			}
		}
	}
	t.Logf("%d completed requests, %d distinct packets, %d frames", len(messages), len(packets), 2*len(packets))
}

func TestRecordedExchange(t *testing.T) {
	r, _ := fixture(t)
	raw, err := os.ReadFile("exchange.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []trace
	if len(raw) > 150000 || json.Unmarshal(raw, &rows) != nil {
		t.Fatal("malformed evidence")
	}
	audit(t, r, rows)
}
