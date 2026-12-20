package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
)

// Write the public bytes into a real FIFO. Only the test holds both ends.
type replayPort struct {
	port   *pipePort
	writer int
	mark   *os.File
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func replayChannel(t *testing.T, p *receiver) *replayPort {
	t.Helper()
	fds := make([]int, 2)
	must(t, syscall.Pipe(fds))
	t.Cleanup(func() { syscall.Close(fds[0]) })
	ch := &replayPort{writer: fds[1]}
	t.Cleanup(func() {
		if ch.writer >= 0 {
			syscall.Close(ch.writer)
		}
	})
	must(t, syscall.SetNonblock(fds[0], true))
	must(t, syscall.SetNonblock(fds[1], true))
	writer, err := os.CreateTemp(t.TempDir(), "state-")
	must(t, err)
	ch.mark = writer
	t.Cleanup(func() { writer.Close() })
	r, err := os.Open(writer.Name())
	must(t, err)
	t.Cleanup(func() { r.Close() })
	must(t, os.Remove(writer.Name()))
	ch.port, err = newPipePort(p, fds[0], int(r.Fd()))
	must(t, err)
	return ch
}

func (ch *replayPort) write(t *testing.T, raw, marker []byte) {
	t.Helper()
	must(t, ch.mark.Truncate(0))
	if raw != nil {
		n, err := syscall.Write(ch.writer, raw)
		must(t, err)
		if n != len(raw) {
			t.Fatal("short write")
		}
	}
	if marker != nil {
		n, err := ch.mark.WriteAt(marker, 0)
		must(t, err)
		if n != len(marker) {
			t.Fatal("short marker")
		}
	}
}

func inputLines(t *testing.T) []string {
	data, err := os.Open("../../data/reader-exercise/publication-input.txt.gz")
	must(t, err)
	defer data.Close()
	z, err := gzip.NewReader(data)
	must(t, err)
	defer z.Close()
	raw, err := io.ReadAll(io.LimitReader(z, 700001))
	must(t, err)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "75304e87dafb27f97bf0728d2c7aaa124600babedae3341c7d23c73ee5c8ec47" {
		t.Fatal("wrong public data")
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func TestPublicationPipeReplay(t *testing.T) {
	var ch *replayPort
	var got bytes.Buffer
	count := 0
	for _, line := range inputLines(t) {
		f := strings.Split(line, " ")
		if f[0] != "R" {
			ch = replayChannel(t, setup(f))
			continue
		}
		clock := pipeClock{number(f[1]), number(f[2])}
		ch.write(t, optional(f[4], 1041), optional(f[3], 40))
		decision, forward, reverse := ch.port.query(pipeQuery{start: clock, end: clock, point: optional(f[5], 80)}, nil)
		fmt.Fprintln(&got, decision, ch.port.sequence, forward, reverse)
		count++
	}
	if count != 562 || fmt.Sprintf("%x", sha256.Sum256(got.Bytes())) != "6e34c7daefdbcd660db12daa81f70997531fa87cbec7909ab58ca8fbba2002d2" {
		t.Fatalf("rows %d, output %x", count, sha256.Sum256(got.Bytes()))
	}
	t.Logf("%d actual FIFO decisions, SHA-256 %x", count, sha256.Sum256(got.Bytes()))
}

func TestPublicationPipeState(t *testing.T) {
	var header []string
	var rows [][]string
	for _, line := range inputLines(t) {
		f := strings.Split(line, " ")
		if f[0] == "T" {
			header = f
			continue
		}
		if header == nil || f[0] != "R" || f[4] == "-" {
			continue
		}
		rows = append(rows, f)
		if len(rows) == 2 {
			break
		}
	}
	if len(rows) != 2 {
		t.Fatal("missing change")
	}
	first, next := rows[0], rows[1]
	clock := pipeClock{number(next[1]), number(next[2])}
	q := pipeQuery{start: clock, end: clock}
	for _, name := range []string{"advance", "empty", "closed", "extra", "short", "partial-marker", "zero-marker", "missing"} {
		t.Run(name, func(t *testing.T) {
			ch := replayChannel(t, setup(header))
			one, mark := field(first[4], 1041), field(first[3], 40)
			two, after := field(next[4], 1041), field(next[3], 40)
			ch.write(t, one, mark)
			var barrier func()
			switch name {
			case "advance":
				barrier = func() { ch.write(t, two, after) }
			case "empty":
				barrier = func() { ch.write(t, two, nil) }
			case "closed":
				must(t, syscall.Close(ch.writer))
				ch.writer = -1
			case "extra":
				ch.write(t, two, mark)
			case "partial-marker":
				ch.write(t, nil, mark[:39])
			case "zero-marker":
				ch.write(t, nil, append(mark[:32:32], make([]byte, 8)...))
			case "short":
				ch.write(t, two[:512], after)
			case "missing":
				ch.write(t, nil, after)
			}
			want := unavailable
			if name == "zero-marker" {
				want = conflict
			}
			code, a, b := ch.port.query(q, barrier)
			if code != want || a != "-" || b != "-" {
				t.Fatal("bad refusal", code, a, b)
			}
			if name == "advance" || name == "empty" {
				if ch.port.sequence != 1 || ch.port.terminal != "" {
					t.Fatal("lost decoded prefix")
				}
				if name == "empty" {
					ch.write(t, nil, after)
				}
				code, a, b = ch.port.query(q, nil)
				if code != "ACCEPT" || a != "OK/2" || b != denied || ch.port.sequence != 2 {
					t.Fatal("wrong updated paths", code, a, b)
				}
			} else if ch.port.terminal != want {
				t.Fatal("did not close")
			}
		})
	}
}
