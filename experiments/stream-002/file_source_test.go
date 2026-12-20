package main

import (
	"fmt"
	"path/filepath"
	"testing"
)

const shortFileHash = "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e"

func TestFileSourceAndRecovery(t *testing.T) {
	const total = 40961
	var seed fileSeed
	for i := range seed {
		seed[i] = byte(i)
	}
	digest := seed.digest(total)
	if fmt.Sprintf("%x", digest) != shortFileHash {
		t.Fatal("INTEROP-008 source mismatch")
	}
	for _, trial := range []struct {
		fault           string
		first, frontier uint64
	}{
		{"prefix7", 20480, 20480 + 7*Chunk},
		{"final", 40960, total},
	} {
		t.Run(trial.fault, func(t *testing.T) {
			sink, err := NewSink(filepath.Join(t.TempDir(), "received"), total, digest)
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			rx := NewReceiver(sink)
			for lane, start := range []uint64{0, trial.first} {
				stop := uint64(total)
				if lane == 0 {
					stop = trial.frontier
				}
				for first := start; first < stop; first += receiveBatch {
					data := make([]byte, min(receiveBatch, total-first))
					seed.fill(data, first)
					for pos := first; pos < min(stop, first+receiveBatch); pos += Chunk {
						record, _ := receiveChunk(total, pos)
						end := min(pos+Chunk, total)
						ready, dup, err := rx.Accept(lane, record, data[pos-first:end-first])
						if err != nil || dup != (lane == 1 && pos < trial.frontier) ||
							ready != (end == total || end%receiveBatch == 0) {
							t.Fatalf("lane %d offset %d ready=%v duplicate=%v error=%v", lane, pos, ready, dup, err)
						}
						if end == total {
							if got, err := sink.Finish(); err != nil || got != digest {
								t.Fatalf("final digest %x, error %v", got, err)
							}
						}
					}
				}
			}
		})
	}
}
