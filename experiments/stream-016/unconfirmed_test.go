// STREAM-016 reuses the STREAM-012 authentication delay and STREAM-015
// virtual pipe. No real-time transfer or peer process is needed.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestFinalRetryOutcome(t *testing.T) {
	for _, test := range []struct {
		name               string
		success, confirmed bool
	}{
		{"quiet", true, false}, {"partial", true, false}, {"ack", true, true},
		{"bad frame", false, false}, {"wrong lane", false, false}, {"grant", false, false},
		{"bad JSON", false, false}, {"EOF", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			withRenewal(t, "renew-send", func(t *testing.T, p *renewalPort) {
				time.Sleep(3 * time.Second)
				p.command(t, grantLine)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				s := p.sender
				if !s.finalRetry() || s.lanes[1].sent != 1 || s.first != 0 || s.deadline != 7_000_000 {
					t.Fatal("missing final retry")
				}
				p.out.Reset()
				if test.name == "partial" {
					p.command(t, "{\"op\":\"ack\"")
				}
				time.Sleep(1_699_999 * time.Microsecond)
				synctest.Wait()
				if p.out.Len() != 0 {
					t.Fatal("early decision", p.out.String())
				}
				switch test.name {
				case "quiet", "partial":
					time.Sleep(time.Microsecond)
				case "ack":
					p.ack(t, 1)
				case "bad frame":
					p.command(t, "{\"op\":\"ack\",\"lane\":1,\"frame\":\"ff\"}\n")
				case "wrong lane":
					p.ack(t, 0)
				case "grant":
					p.command(t, grantLine)
				case "bad JSON":
					p.command(t, "?\n")
				case "EOF":
					if err := p.in.Close(); err != nil {
						t.Fatal(err)
					}
				}
				p.expectExit(t, test.success)
				if test.confirmed {
					if s.first != s.total || s.lanes[1].received != 1 ||
						!strings.Contains(p.out.String(), "\"op\":\"accepted\"") || !strings.HasSuffix(p.out.String(), "{\"done\":true}\n") {
						t.Fatal("missing timely confirmation", p.out.String())
					}
					return
				}
				want := ""
				if test.success {
					want = "{\"at\":6700000,\"first\":0,\"lane\":1,\"op\":\"unconfirmed\"}\n"
				}
				if p.out.String() != want || s.first != 0 || s.lanes[1].received != 0 || s.lanes[1].sent != 1 {
					t.Fatal("unexpected output or progress", p.out.String())
				}
			})
		})
	}
}

func TestFinalRetryChecksBothBounds(t *testing.T) {
	for _, grantFirst := range []bool{false, true} {
		for _, tc := range []struct {
			before    int
			badDigest bool
			want      error
		}{
			{3, false, nil}, // The real AEAD takes two virtual microseconds.
			{2, false, errUnconfirmed},
			{1, false, errUnconfirmed},
			{0, false, errUnconfirmed}, // An ACK is queued when the timer is due.
			{-1, false, errUnconfirmed},
			{3, true, errWire},
		} {
			name := fmt.Sprintf("grantFirst%t/before%d/badDigest%t", grantFirst, tc.before, tc.badDigest)
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s, auth, m := pendingAck(t, true, true, tc.badDigest)
					s.renewSend = true
					if grantFirst {
						s.lanes[1].until = 6_700_000
					}
					boundary := min(s.deadline, s.lanes[1].until)
					at := int64(boundary) - int64(tc.before)
					origin := time.Now().Add(-time.Duration(at) * time.Microsecond)
					input := make(chan fields, 1)
					input <- m
					var out bytes.Buffer
					err := s.wait(origin, input, json.NewEncoder(&out))
					if err != tc.want || (auth.calls == 1) != (tc.before > 0) {
						t.Fatal("wrong outcome or authentication order", err, auth.calls)
					}
					if err == nil {
						if s.first != s.total || s.now != boundary-1 || s.lanes[1].received != 1 || out.Len() == 0 {
							t.Fatal("missing timely ACK")
						}
					} else if s.first != 40_960 || out.Len() != 0 || s.lanes[1].received != 0 ||
						(err == errUnconfirmed && s.now < boundary) {
						t.Fatal("incorrect progress after rejection or expiry")
					}
				})
			})
		}
	}
}

func TestUnconfirmedUsesOutstandingBatch(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Chmod(".", 0700); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 43_520)
	if err := os.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
	var s session
	if err := s.init(renewalConfig(t, data, 4_000_000), "renew-send"); err != nil {
		t.Fatal(err)
	}
	defer s.input.file.Close()
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		p := &renewalPort{sender: &s, in: writer, result: make(chan error, 1)}
		go func() { p.result <- s.auto(bufio.NewReaderSize(reader, 65536), &p.out) }()
		p.command(t, "{\"op\":\"start\"}\n")
		l := &s.lanes[0]
		for first := uint64(0); first < 40_960; first += receiveBatch {
			r := Record{Kind: 2, Hop: 6, Count: 8, First: first, Offset: first + receiveBatch, Context: l.context, Seq: l.received + 1}
			raw, err := Seal(l.ack, l.in, r, nil, s.total)
			if err != nil {
				t.Fatal(err)
			}
			p.command(t, fmt.Sprintf("{\"op\":\"ack\",\"lane\":0,\"frame\":\"%x\"}\n", raw))
		}
		time.Sleep(3 * time.Second)
		p.command(t, grantLine)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !s.finalRetry() || s.lanes[1].sent != 2 || l.received != 4 {
			t.Fatal("missing two-chunk retry")
		}
		p.out.Reset()
		time.Sleep(1_700_000 * time.Microsecond)
		p.expectExit(t, true)
		if p.out.String() != "{\"at\":6700000,\"first\":40960,\"lane\":1,\"op\":\"unconfirmed\"}\n" ||
			s.first != 40_960 || s.lanes[1].sent != 2 || s.lanes[1].received != 0 {
			t.Fatal("missing outstanding offset or unexpected completion", p.out.String())
		}
	})
}

func TestUnconfirmedScope(t *testing.T) {
	for _, tc := range []struct {
		name                string
		renew, final, retry bool
	}{
		{"legacy", false, true, true},
		{"intermediate", true, false, true},
		{"first final send on alternate", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, _, _ := pendingAck(t, tc.final, true, false)
				s.renewSend, s.retry = tc.renew, tc.retry
				var out bytes.Buffer
				if err := s.wait(time.Now(), nil, json.NewEncoder(&out)); err != errWire || out.Len() != 0 {
					t.Fatal("changed original expiry behavior", err, out.String())
				}
			})
		})
	}
}
