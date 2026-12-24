package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestObjectSource(t *testing.T) {
	buf := make([]byte, 131073)
	for _, offset := range []uint64{0, 1, 250, 251, Chunk, 999_998_720} {
		Fill(buf, offset)
		for i, b := range buf {
			if b != byte((offset+uint64(i))%251) {
				t.Fatalf("offset %d byte %d", offset, i)
			}
		}
		if offset == 0 && ObjectDigest(uint64(len(buf))) != sha256.Sum256(buf) {
			t.Fatal("partial page digest")
		}
	}
	// STREAM-001 independent file digest. Here only the hash input is streamed.
	const expected = "92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e"
	if got := fmt.Sprintf("%x", ObjectDigest(1_000_000_000)); got != expected {
		t.Fatalf("full source digest %s", got)
	}
}

func testObjectSink(t *testing.T, total uint64) (*Sink, string) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "received.bin")
	s, err := NewSink(name, total, ObjectDigest(total))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s, name
}

func expectChunk(t *testing.T, s *Sink, offset uint64, data []byte, duplicate bool) {
	t.Helper()
	got, err := s.Write(offset, data)
	if err != nil || got != duplicate {
		t.Fatalf("offset %d duplicate=%v error=%v", offset, got, err)
	}
}

func expectFailedSink(t *testing.T, s *Sink) {
	t.Helper()
	if sum, err := s.Finish(); err == nil || sum != [32]byte{} {
		t.Fatal("unverified completion")
	}
	first := make([]byte, Chunk)
	Fill(first, 0)
	if dup, err := s.Write(0, first); err == nil || dup {
		t.Fatal("failed sink accepted another chunk")
	}
	if _, err := s.Finish(); err == nil {
		t.Fatal("failed sink recovered")
	}
}

func TestSinkOrderedWritesAndRetries(t *testing.T) {
	for _, total := range []uint64{1, Chunk, 2*Chunk + 1, 65_537} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			s, name := testObjectSink(t, total)
			original := make([]byte, total)
			Fill(original, 0)
			for pos := uint64(0); pos < total; pos += Chunk {
				end := min(pos+Chunk, total)
				chunk := original[pos:end]
				expectChunk(t, s, pos, chunk, false)
				expectChunk(t, s, pos, chunk, true)
				if s.Next() != end {
					t.Fatalf("prefix %d want %d", s.Next(), end)
				}
			}
			expectChunk(t, s, 0, original[:min(total, Chunk)], true)
			last := (total - 1) / Chunk * Chunk
			for range 2 {
				sum, err := s.Finish()
				if err != nil || sum != sha256.Sum256(original) {
					t.Fatalf("finish %x %v", sum, err)
				}
				expectChunk(t, s, last, original[last:], true)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Finish(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("closed sink finished")
			}
			if _, err := s.Write(last, original[last:]); !errors.Is(err, os.ErrClosed) {
				t.Fatal("closed sink accepted a retry")
			}
			info, err := os.Stat(name)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("private file %v %v", info, err)
			}
			stored, err := os.ReadFile(name)
			if err != nil || !bytes.Equal(stored, original) {
				t.Fatal("destination differs")
			}
		})
	}
}

func TestSinkExclusiveAdmission(t *testing.T) {
	file := filepath.Join(t.TempDir(), "target")
	for _, total := range []uint64{0, 1_000_000_001, ^uint64(0)} {
		if _, err := NewSink(file, total, [32]byte{}); err == nil {
			t.Fatal("invalid length admitted")
		}
	}
	if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := file + ".link"
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{file, link} {
		if _, err := NewSink(name, 1, ObjectDigest(1)); !errors.Is(err, os.ErrExist) {
			t.Fatalf("exclusive open %v", err)
		}
	}
	if contents, err := os.ReadFile(file); err != nil || string(contents) != "keep" {
		t.Fatal("target overwritten")
	}
}

func TestSinkRejectsBadChunks(t *testing.T) {
	for _, bad := range []struct {
		name   string
		offset uint64
		size   int
	}{
		{"gap", 2 * Chunk, 1}, {"unaligned", 1, Chunk}, {"short", Chunk, Chunk - 1},
		{"long", Chunk, Chunk + 1}, {"empty", Chunk, 0}, {"past-end", 3 * Chunk, Chunk},
		{"overflow", ^uint64(0), Chunk}, {"short-duplicate", 0, 1},
	} {
		t.Run(bad.name, func(t *testing.T) {
			s, _ := testObjectSink(t, 2*Chunk+1)
			first := make([]byte, Chunk)
			Fill(first, 0)
			expectChunk(t, s, 0, first, false)
			if dup, err := s.Write(bad.offset, make([]byte, bad.size)); err == nil || dup || s.Next() != Chunk {
				t.Fatal("bad chunk accepted")
			}
			expectFailedSink(t, s)
		})
	}
}

func TestSinkDuplicateMatchesStoredBytes(t *testing.T) {
	for _, damageFile := range []bool{false, true} {
		s, name := testObjectSink(t, Chunk)
		buf := make([]byte, Chunk)
		Fill(buf, 0)
		expectChunk(t, s, 0, buf, false)
		buf[0] ^= 1
		if damageFile {
			if err := os.WriteFile(name, buf, 0600); err != nil {
				t.Fatal(err)
			}
			buf[0] ^= 1
		}
		if dup, err := s.Write(0, buf); err == nil || dup {
			t.Fatal("conflicting duplicate accepted")
		}
		expectFailedSink(t, s)
	}
}

func TestSinkRejectsConflictAfterSeal(t *testing.T) {
	s, _ := testObjectSink(t, Chunk+1)
	data := make([]byte, Chunk+1)
	Fill(data, 0)
	expectChunk(t, s, 0, data[:Chunk], false)
	expectChunk(t, s, Chunk, data[Chunk:], false)
	if _, err := s.Finish(); err != nil {
		t.Fatal(err)
	}
	data[Chunk] ^= 1
	if dup, err := s.Write(Chunk, data[Chunk:]); err == nil || dup {
		t.Fatal("conflicting final retry accepted")
	}
	expectFailedSink(t, s)
}

func TestSinkRechecksFileBeforeCompletion(t *testing.T) {
	for _, change := range []string{"incomplete", "truncated", "extended", "corrupt", "replaced", "symlink", "missing"} {
		t.Run(change, func(t *testing.T) {
			s, name := testObjectSink(t, Chunk)
			if change == "incomplete" {
				expectFailedSink(t, s)
				return
			}
			buf := make([]byte, Chunk)
			Fill(buf, 0)
			expectChunk(t, s, 0, buf, false)
			var err error
			switch change {
			case "truncated":
				err = os.Truncate(name, Chunk-1)
			case "extended":
				err = os.Truncate(name, Chunk+1)
			case "corrupt":
				buf[len(buf)-1] ^= 1
				err = os.WriteFile(name, buf, 0600)
			case "replaced", "symlink", "missing":
				if err = os.Rename(name, name+".old"); err != nil {
					t.Fatal(err)
				}
				if change == "replaced" {
					err = os.WriteFile(name, buf, 0600)
				} else if change == "symlink" {
					err = os.Symlink(name+".old", name)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			expectFailedSink(t, s)
		})
	}
}
