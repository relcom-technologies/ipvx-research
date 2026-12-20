// STREAM-015 virtual clock tests. Each case runs only one sender in memory.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	grantLine  = "{\"op\":\"grant\",\"lane\":1,\"until\":6700000}\n"
	renewLine  = "{\"at\":2500000,\"lane\":1,\"op\":\"renew\",\"until\":6700000}\n"
	expiryLine = "{\"at\":4000000,\"lane\":1,\"op\":\"expired\"}\n"
)

func renewalConfig(t *testing.T, data []byte, until int) fields {
	t.Helper()
	var lanes []reply
	for _, peer := range []byte{23, 3} {
		key := func(n byte) string { return strings.Repeat(fmt.Sprintf("%02x", peer+n), 32) }
		lanes = append(lanes, reply{"peer": peer, "until": until, "context": key(1), "data": key(2),
			"ack": key(3), "read": key(4), "send": key(5)})
	}
	encoded, err := json.Marshal(reply{"op": "init", "source": 1, "total": len(data),
		"sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "lanes": lanes})
	var m fields
	if err != nil || json.Unmarshal(encoded, &m) != nil {
		t.Fatal("bad renewal fixture")
	}
	return m
}

type renewalPort struct {
	sender *session
	in     *io.PipeWriter
	out    bytes.Buffer
	result chan error
}

func (p *renewalPort) command(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(p.in, line); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
}

func (p *renewalPort) expectExit(t *testing.T, success bool) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-p.result:
		if (err == nil) != success {
			t.Fatal("unexpected termination", err, p.out.String())
		}
	default:
		t.Fatal("sender still waiting", p.out.String())
	}
}

func (p *renewalPort) ack(t *testing.T, id int) {
	t.Helper()
	s := p.sender
	l := &s.lanes[id]
	frame, err := Seal(l.ack, l.in, Record{Kind: 2, Hop: 6, Count: 1, First: 0, Offset: 1, Context: l.context, Seq: 1}, s.digest[:], s.total)
	if err != nil {
		t.Fatal(err)
	}
	p.command(t, fmt.Sprintf("{\"op\":\"ack\",\"lane\":%d,\"frame\":\"%x\"}\n", id, frame))
}

func withRenewal(t *testing.T, mode string, test func(*testing.T, *renewalPort)) {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := os.Chmod(".", 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte{0xab}
	if err := os.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, expiry := range []int{3_999_999, 4_000_001} {
		if new(session).init(renewalConfig(t, data, expiry), "renew-send") == nil {
			t.Fatal("unexpected initial grant accepted")
		}
	}
	s := new(session)
	if err := s.init(renewalConfig(t, data, 4_000_000), mode); err != nil {
		t.Fatal(err)
	}
	defer s.input.file.Close()
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		p := &renewalPort{sender: s, in: writer, result: make(chan error, 1)}
		go func() { p.result <- s.auto(bufio.NewReaderSize(reader, 65536), &p.out) }()
		p.command(t, "{\"op\":\"start\"}\n")
		if s.deadline != 5_000_000 || s.lanes[0].sent != 1 || !s.waiting ||
			!strings.Contains(p.out.String(), "\"op\":\"batch\"") {
			t.Fatal("missing primary batch", p.out.String())
		}
		p.out.Reset()
		test(t, p)
	})
}

func TestRenewalQuietExpiry(t *testing.T) {
	withRenewal(t, "renew-send", func(t *testing.T, p *renewalPort) {
		p.command(t, "{\"op\":\"grant\"") // A partial line must never suppress either timer.
		time.Sleep(2_499_999 * time.Microsecond)
		synctest.Wait()
		if p.out.Len() != 0 {
			t.Fatal("early renewal")
		}
		time.Sleep(1_500_000 * time.Microsecond)
		synctest.Wait()
		if p.out.String() != renewLine {
			t.Fatal("missing or duplicate request", p.out.String())
		}
		time.Sleep(time.Microsecond)
		p.expectExit(t, true)
		if p.out.String() != renewLine+expiryLine || p.sender.lanes[1].sent != 0 || p.sender.first != 0 {
			t.Fatal("expiry produced a retry or completion", p.out.String())
		}
	})
}

func TestRenewalKeepsDeadlines(t *testing.T) {
	withRenewal(t, "renew-send", func(t *testing.T, p *renewalPort) {
		time.Sleep(3_999_999 * time.Microsecond)
		p.command(t, grantLine)
		s := p.sender
		const confirmation = "{\"at\":3999999,\"lane\":1,\"op\":\"granted\",\"until\":6700000}\n"
		if p.out.String() != renewLine+confirmation || s.lanes[0].until != 4_000_000 ||
			s.lanes[1].until != 6_700_000 || s.deadline != 5_000_000 {
			t.Fatal("incorrect extension", p.out.String())
		}
		p.out.Reset()
		time.Sleep(time.Second)
		synctest.Wait()
		if p.out.Len() != 0 {
			t.Fatal("early retry", p.out.String())
		}
		time.Sleep(time.Microsecond)
		synctest.Wait()
		if s.lanes[1].sent != 1 || s.deadline != 7_000_000 || !strings.Contains(p.out.String(), "\"op\":\"batch\"") {
			t.Fatal("missing retry", p.out.String())
		}
		p.out.Reset()
		p.ack(t, 1)
		p.expectExit(t, true)
		if !strings.Contains(p.out.String(), "\"op\":\"accepted\"") || !strings.HasSuffix(p.out.String(), "{\"done\":true}\n") {
			t.Fatal("missing retry ACK", p.out.String())
		}
	})
}

func TestRenewalPrimaryACK(t *testing.T) {
	for _, at := range []int{2_499_999, 3_999_999} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			withRenewal(t, "renew-send", func(t *testing.T, p *renewalPort) {
				time.Sleep(time.Duration(at) * time.Microsecond)
				p.ack(t, 0)
				p.expectExit(t, true)
				if strings.Contains(p.out.String(), renewLine) != (at >= 2_500_000) ||
					!strings.HasSuffix(p.out.String(), "{\"done\":true}\n") || p.sender.lanes[1].sent != 0 {
					t.Fatal("primary ACK lost", p.out.String())
				}
			})
		})
	}
}

func TestUnrequestedAndInvalidGrant(t *testing.T) {
	for _, which := range []string{"early", "wrong lane", "wrong expiry", "duplicate"} {
		t.Run(which, func(t *testing.T) {
			withRenewal(t, "renew-send", func(t *testing.T, p *renewalPort) {
				if which != "early" {
					time.Sleep(2_500_000 * time.Microsecond)
					synctest.Wait()
					if p.out.String() != renewLine {
						t.Fatal("missing renewal", p.out.String())
					}
				}
				line := grantLine
				expected := uint64(4_000_000)
				switch which {
				case "early":
					time.Sleep(2_499_999 * time.Microsecond)
				case "wrong lane":
					line = strings.Replace(line, "\"lane\":1", "\"lane\":0", 1)
				case "wrong expiry":
					line = strings.Replace(line, "6700000", "6699999", 1)
				case "duplicate":
					p.command(t, line)
					expected = 6_700_000
				}
				p.out.Reset()
				p.command(t, line)
				p.expectExit(t, false)
				if p.out.Len() != 0 || p.sender.lanes[1].until != expected || p.sender.lanes[0].until != 4_000_000 {
					t.Fatal("unexpected grant", p.out.String())
				}
			})
		})
	}
}

func TestRenewalLateWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &session{renewSend: true, waiting: true, deadline: 5_000_000}
		s.lanes[0].until, s.lanes[1].until = 4_000_000, 4_000_000
		commands := make(chan fields, 1)
		commands <- readCommand(bufio.NewReader(strings.NewReader(grantLine)))
		var out bytes.Buffer
		expired, err := s.waitRenewal(time.Now().Add(-4*time.Second), commands, &out)
		if err != nil || !expired || out.String() != expiryLine || s.lanes[1].until != 4_000_000 {
			t.Fatal("late wakeup revived a grant", out.String(), err)
		}
	})
}

func TestFileSendDoesNotRequest(t *testing.T) {
	withRenewal(t, "file-send", func(t *testing.T, p *renewalPort) {
		time.Sleep(3 * time.Second)
		p.ack(t, 0)
		p.expectExit(t, true)
		if strings.Contains(p.out.String(), "renew") {
			t.Fatal("legacy file sender requested a grant")
		}
	})
}

func TestRenewalAlreadyQueuedGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &session{renewSend: true, waiting: true, deadline: 5_000_000}
		s.lanes[0].until, s.lanes[1].until = 4_000_000, 4_000_000
		commands := make(chan fields, 1)
		commands <- readCommand(bufio.NewReader(strings.NewReader(grantLine)))
		var out bytes.Buffer
		expired, err := s.waitRenewal(time.Now().Add(-2500*time.Millisecond), commands, &out)
		if err == nil || expired || out.Len() != 0 || s.lanes[1].until != 4_000_000 {
			t.Fatal("queued grant preceded request", out.String(), err)
		}
	})
}

func TestRenewalLateFinalBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &session{renewSend: true, waiting: true, deadline: 7_800_000}
		s.lanes[0].until, s.lanes[1].until = 4_000_000, 4_000_000
		var out bytes.Buffer
		expired, err := s.waitRenewal(time.Now().Add(-2800*time.Millisecond), nil, &out)
		expected := strings.Replace(renewLine, "2500000", "2800000", 1) + expiryLine
		if err != nil || !expired || out.String() != expected {
			t.Fatal("alarm moved with the batch", out.String(), err)
		}
	})
}
