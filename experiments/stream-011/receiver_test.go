// The tests use local files, generated fixture keys and controlled clocks.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const tailStart = 4 * receiveBatch

func frameCommand(t *testing.T, s *session, id int, offset uint64) fields {
	t.Helper()
	l := &s.lanes[id]
	first := offset / receiveBatch * receiveBatch
	count := min(uint64(8), (s.total-first+Chunk-1)/Chunk)
	r := Record{Kind: 1, Hop: 6, First: first, Count: uint16(count),
		Offset: offset, Context: l.context, Seq: l.received + 1}
	raw, err := Seal(l.data, l.in, r, make([]byte, min(Chunk, s.total-offset)), s.total)
	if err != nil {
		t.Fatal(err)
	}
	return readCommand(bufio.NewReader(strings.NewReader(
		fmt.Sprintf("{\"op\":\"data\",\"lane\":%d,\"frames\":[\"%x\"]}\n", id, raw))))
}

func clockAt(us uint64) func() uint64 {
	return func() uint64 { return us }
}

// Stop one frame before the primary digest ACK.
func tailReceiver(t *testing.T) *session {
	t.Helper()
	const total = tailStart + 2*Chunk
	sink, err := NewSink(filepath.Join(t.TempDir(), "received"), total, sha256.Sum256(make([]byte, total)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	s := &session{rx: NewReceiver(sink), total: total, receive7: true}
	for i, peer := range []byte{3, 23} {
		key := func(n byte) string {
			return hex.EncodeToString(bytes.Repeat([]byte{peer + n}, 32))
		}
		raw, err := json.Marshal(reply{"peer": peer, "until": 4_000_000, "context": key(1),
			"read": key(2), "send": key(3), "data": key(4), "ack": key(5)})
		var config fields
		if err != nil || json.Unmarshal(raw, &config) != nil ||
			s.lanes[i].setup(config, peer, make(map[[32]byte]bool)) != nil {
			t.Fatal("invalid lane fixture")
		}
	}
	for pos := uint64(0); pos < total-Chunk; pos += Chunk {
		if done, err := s.receiveEvent(frameCommand(t, s, 0, pos), clockAt(100), io.Discard); done || err != nil {
			t.Fatal("primary data stopped", err)
		}
	}
	return s
}

type delayedSubmission struct {
	bytes.Buffer
	at uint64
}

func (w *delayedSubmission) Write(p []byte) (int, error) {
	w.at += 20
	return w.Buffer.Write(p)
}

func sealedReceiver(t *testing.T) *session {
	t.Helper()
	s := tailReceiver(t)
	out := &delayedSubmission{at: 100}
	done, err := s.receiveEvent(frameCommand(t, s, 0, tailStart+Chunk), func() uint64 { return out.at }, out)
	if done || err != nil || s.lingerUntil != 7_000_120 ||
		!strings.Contains(out.String(), `{"at":120,"limit":7000120,"op":"sealed"}`) {
		t.Fatalf("missing post-submission anchor: %s (%v)", out.String(), err)
	}
	return s
}

func TestReceiverRetryBoundaries(t *testing.T) {
	for _, grant := range []uint64{6_700_000, 7_000_120, 7_500_000} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("grant%d/late%t", grant, late), func(t *testing.T) {
				s := sealedReceiver(t)
				m := readCommand(bufio.NewReader(strings.NewReader(
					fmt.Sprintf("{\"op\":\"grant\",\"lane\":1,\"until\":%d}\n", grant))))
				if done, err := s.receiveEvent(m, clockAt(3_200_000), io.Discard); done || err != nil {
					t.Fatal("renewal failed", err)
				}
				cut := min(grant, 7_000_120)
				if s.receiveDeadline() != cut || s.lingerUntil != 7_000_120 {
					t.Fatal("renewal moved fixed limit")
				}
				var out bytes.Buffer
				done, err := s.receiveEvent(frameCommand(t, s, 1, tailStart), clockAt(cut-2), &out)
				if done || err != nil || !strings.Contains(out.String(), `"ack":""`) ||
					s.rx.cursor != tailStart+Chunk || s.rx.sink.Next() != s.total {
					t.Fatal("incomplete retry", out.String(), err)
				}
				out.Reset()
				when := cut - 1
				if late {
					when = cut
				}
				done, err = s.receiveEvent(frameCommand(t, s, 1, tailStart+Chunk), clockAt(when), &out)
				if late {
					reason := "limit"
					if grant < s.lingerUntil {
						reason = "grant"
					}
					want := fmt.Sprintf(`{"at":%d,"op":"closed","partial":true,"reason":"%s"}`, cut, reason)
					if err == nil || out.String() != want+"\n" || s.lanes[1].sent != 0 {
						t.Fatal("expected expired partial retry", out.String(), err)
					}
				} else if err != nil || !done || s.lanes[1].sent != 1 ||
					!strings.Contains(out.String(), `"reason":"retry"`) || !strings.HasSuffix(out.String(), "{\"done\":true}\n") {
					t.Fatal("missing successful close", out.String(), err)
				}
			})
		}
	}
}

func TestReceiverCrossingDuringPreparation(t *testing.T) {
	for _, stage := range []string{"authentication", "seal", "submission"} {
		t.Run(stage, func(t *testing.T) {
			s := sealedReceiver(t)
			if done, err := s.receiveEvent(frameCommand(t, s, 1, tailStart), clockAt(200), io.Discard); done || err != nil {
				t.Fatal(err)
			}
			final := frameCommand(t, s, 1, tailStart+Chunk)
			l := &s.lanes[1]
			var out bytes.Buffer
			afterSeal := 0
			clock := func() uint64 {
				if l.sent > 0 {
					afterSeal++
				}
				if (stage == "authentication" && l.received == 2) ||
					(stage == "seal" && afterSeal > 0) || (stage == "submission" && afterSeal > 1) {
					return l.until
				}
				return l.until - 1
			}
			_, err := s.receiveEvent(final, clock, &out)
			if err == nil || out.Len() != 0 || (stage == "authentication" && s.rx.cursor != tailStart+Chunk) {
				t.Fatal("expired comparison or ACK", out.String(), err)
			}
		})
	}
}

func TestReceiverStalledInput(t *testing.T) {
	s := sealedReceiver(t)
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		defer writer.Close()
		var out bytes.Buffer
		result := make(chan error, 1)
		go func() { result <- s.auto(bufio.NewReaderSize(reader, 65536), &out) }()
		if _, err := io.WriteString(writer, "{\"op\":\"start\"}\n{\"op\":\"grant\""); err != nil {
			t.Fatal(err)
		}
		time.Sleep(4*time.Second - time.Microsecond)
		synctest.Wait()
		if out.Len() != 0 {
			t.Fatal("early close", out.String())
		}
		time.Sleep(time.Microsecond)
		synctest.Wait()
		select {
		case err := <-result:
			if err != nil || !strings.Contains(out.String(), `{"at":4000000,"op":"closed","partial":false,"reason":"grant"}`) {
				t.Fatal("missed quiet deadline", out.String(), err)
			}
		default:
			t.Fatal("blocked on incomplete command")
		}
	})
}

func TestReceiverCommandLimits(t *testing.T) {
	s := sealedReceiver(t)
	for _, raw := range []string{
		`{"op":"finish"}`, `{"op":"timeout"}`, `{"op":"grant","lane":0,"until":4500000}`,
		`{"op":"grant","lane":1,"until":4500000,"now":100}`, `{"op":"grant","lane":true,"until":4500000}`,
		`{"op":"grant","lane":1,"until":null}`, `{"op":"grant","lane":1,"until":4500000,"until":4500001}`,
		`{"op":"data","lane":1,"frames":[]}`, `{"op":"data","lane":3,"frames":[""]}`,
	} {
		m := readCommand(bufio.NewReader(strings.NewReader(raw + "\n")))
		var out bytes.Buffer
		if _, err := s.receiveEvent(m, clockAt(250), &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid command", raw)
		}
	}
}
