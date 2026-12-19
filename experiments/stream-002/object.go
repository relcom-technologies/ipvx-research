package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const objectLimit = 1_000_000_000

// A whole number of periods lets both source operations reuse this page.
var sourcePage = func() [251 * 256]byte {
	var page [251 * 256]byte
	for i := range page {
		page[i] = byte(i % 251)
	}
	return page
}()

// Fill reproduces the STREAM-001 test source at an arbitrary byte offset.
func Fill(dst []byte, offset uint64) {
	start := offset % 251
	for len(dst) > 0 {
		n := copy(dst, sourcePage[start:])
		dst = dst[n:]
		start = 0
	}
}

// ObjectDigest hashes the local test source. Oversized requests return zero.
func ObjectDigest(total uint64) (sum [32]byte) {
	if total > objectLimit {
		return sum
	}
	h := sha256.New()
	for total > 0 {
		n := min(total, uint64(len(sourcePage)))
		h.Write(sourcePage[:n])
		total -= n
	}
	h.Sum(sum[:0])
	return sum
}

// Sink belongs to one receiver. Callers serialize all operations and keep
// the local directory private throughout the trial. A failed transfer stops.
type Sink struct {
	file        *os.File
	total, next uint64
	expected    [32]byte
	scratch     [Chunk]byte
	failed      error
	sealed      bool
}

// NewSink creates an exclusive staging file at a locally selected path.
func NewSink(file string, total uint64, digest [32]byte) (*Sink, error) {
	if !filepath.IsAbs(file) || total == 0 || total > objectLimit {
		return nil, errors.New("invalid object path or length")
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	return &Sink{file: f, total: total, expected: digest}, nil
}

// Next returns the first byte outside the contiguous stored prefix.
func (s *Sink) Next() uint64 { return s.next }

// Write stores a complete aligned chunk or compares a retry against the
// existing file. Only a byte-identical retry can succeed after sealing.
func (s *Sink) Write(offset uint64, payload []byte) (bool, error) {
	if s.file == nil {
		return false, os.ErrClosed
	}
	if s.failed != nil {
		return false, s.failed
	}
	if offset >= s.total || offset > s.next || offset%Chunk != 0 ||
		uint64(len(payload)) != min(uint64(Chunk), s.total-offset) {
		s.failed = errors.New("invalid object chunk")
		return false, s.failed
	}
	if offset < s.next {
		stored := s.scratch[:len(payload)]
		if _, err := s.file.ReadAt(stored, int64(offset)); err != nil {
			s.failed = err
		} else if !bytes.Equal(stored, payload) {
			s.failed = errors.New("conflicting duplicate")
		}
		return s.failed == nil, s.failed
	}
	// Writes go directly to the file descriptor. No userspace buffer
	// needs flushing before a duplicate check or final synchronization.
	if _, err := s.file.WriteAt(payload, int64(offset)); err != nil {
		s.failed = err
		return false, err
	}
	s.next += uint64(len(payload))
	return false, nil
}

// Finish verifies the stored object before permitting a final acknowledgement.
// A repeated acknowledgement can use the result of the completed readback.
func (s *Sink) Finish() ([32]byte, error) {
	if s.file == nil {
		return [32]byte{}, os.ErrClosed
	}
	if !s.sealed && s.failed == nil {
		s.failed = s.seal()
		s.sealed = s.failed == nil
	}
	if s.failed != nil {
		return [32]byte{}, s.failed
	}
	return s.expected, nil
}

func (s *Sink) seal() error {
	if s.next != s.total {
		return errors.New("incomplete object")
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	original, err := s.file.Stat()
	if err != nil {
		return err
	}
	matches := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 &&
			info.Size() == int64(s.total) && os.SameFile(original, info)
	}
	path := s.file.Name()
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !matches(named) {
		return errors.New("object path or size changed")
	}

	// Keep the original descriptor open across the reopen to pin the inode.
	reader, err := os.Open(path)
	if err != nil {
		return err
	}
	writer := s.file
	s.file = reader
	if err := writer.Close(); err != nil {
		return err
	}
	reopened, err := reader.Stat()
	if err != nil {
		return err
	}
	if !matches(reopened) {
		return errors.New("reopened object differs")
	}
	h := sha256.New()
	if _, err := io.CopyN(h, reader, int64(s.total)); err != nil {
		return err
	}
	final, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !matches(final) || !bytes.Equal(h.Sum(nil), s.expected[:]) {
		return errors.New("object verification failed")
	}
	return nil
}

// Close releases the descriptor. The trial owns the private file's lifetime.
func (s *Sink) Close() error {
	if s.file == nil {
		return nil
	}
	f := s.file
	s.file = nil
	return f.Close()
}
