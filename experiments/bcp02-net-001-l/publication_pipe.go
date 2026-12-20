package main

import (
	"bytes"
	"encoding/binary"
	"syscall"
)

// pipePort borrows both descriptors for the lifetime of a single receiver.
// Only the test controller supplies clock samples and the optional barrier.
type pipePort struct {
	*receiver
	fifo, marker int
}

type pipeClock struct {
	tick, wall int64
}

type pipeQuery struct {
	start, end   pipeClock
	point, saved []byte
}

func readOnlyDescriptor(fd int, fifo bool) error {
	if fd < 3 || (fifo && fd >= syscall.FD_SETSIZE) {
		return syscall.EINVAL
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 {
		return errno
	}
	if flags&syscall.O_ACCMODE != syscall.O_RDONLY {
		return syscall.EINVAL
	}
	if fifo {
		if st.Mode&syscall.S_IFMT != syscall.S_IFIFO || flags&syscall.O_NONBLOCK == 0 {
			return syscall.EINVAL
		}
	} else if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 0 {
		return syscall.EINVAL
	}
	return nil
}

func newPipePort(r *receiver, fifo, marker int) (*pipePort, error) {
	if err := readOnlyDescriptor(fifo, true); err != nil {
		return nil, err
	}
	if err := readOnlyDescriptor(marker, false); err != nil {
		return nil, err
	}
	return &pipePort{receiver: r, fifo: fifo, marker: marker}, nil
}

// The descriptor was range-checked before construction. Either readable
// data or EOF sets the bit. Do not remove any bytes after the sampled prefix.
func (p *pipePort) pendingOrEOF() (bool, error) {
	for {
		var set syscall.FdSet
		const width = syscall.FD_SETSIZE / len(set.Bits)
		word := p.fifo / width
		set.Bits[word] |= 1 << (p.fifo % width)
		if err := selectRead(p.fifo, &set); err != nil {
			if err == syscall.EINTR {
				continue
			}
			return false, err
		}
		return set.Bits[word] != 0, nil
	}
}

// A zero return without a failure represents an empty marker. With the
// pinned key fixed, comparing validated sequences compares all 40 bytes.
func (p *pipePort) readMarker() (uint64, string) {
	var buf [41]byte
	for {
		n, err := syscall.Pread(p.marker, buf[:], 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, unavailable
		}
		if n == 0 {
			return 0, ""
		}
		if n != 40 || !bytes.Equal(buf[:32], p.key) {
			return 0, unavailable
		}
		seq := binary.BigEndian.Uint64(buf[32:40])
		if seq == 0 || seq < p.sequence {
			return 0, conflict
		}
		return seq, ""
	}
}

func (p *pipePort) drain(target uint64, barrier func()) (bool, string) {
	if target-p.sequence > 8 {
		return false, unavailable
	}
	var raw [1041]byte
	for p.sequence < target {
		n, err := syscall.Read(p.fifo, raw[:])
		if err == syscall.EINTR {
			continue
		}
		if err != nil || n != len(raw) {
			return false, unavailable
		}
		if failure := p.admit(raw[:]); failure != "" {
			return false, failure
		}
	}
	pending, err := p.pendingOrEOF()
	if err != nil {
		return false, unavailable
	}
	if barrier != nil {
		barrier()
	}
	after, failure := p.readMarker()
	if failure != "" || after != target {
		return false, failure
	}
	if pending {
		return false, unavailable
	}
	return true, ""
}

func (p *pipePort) sample(clock pipeClock, caller uint64) string {
	if failure := p.observe(clock.tick, clock.wall, nil, nil); failure != "" {
		return failure
	}
	if p.utc > caller+5 || caller > p.utc+5 {
		return untrusted
	}
	// The greatest observed UTC offset cannot decrease. Compare in
	// seconds to avoid multiplying a full-width deadline by 1e9.
	if p.permitEnd != 0 && (caller >= p.permitEnd || uint64((p.tick+p.greatest)/second) >= p.permitEnd) {
		return untrusted
	}
	return ""
}

func (p *pipePort) useAge(s *snapshot, caller uint64) string {
	if failure := p.age(s); failure != "" {
		return failure
	}
	if s.timestamp() > caller+5 {
		return untrusted
	}
	if caller > s.timestamp()+1800 {
		return "STATE_STALE"
	}
	return ""
}

func (p *pipePort) lookup(checkpoint []byte) *snapshot {
	for i := range p.history {
		if bytes.Equal(p.history[i].Checkpoint[:], checkpoint) {
			return &p.history[i]
		}
	}
	return nil
}

// Revalidate after decoding, even if a closed port can now only report
// unavailability or the eventual expiry of its last decoded checkpoint.
func (p *pipePort) view(q pipeQuery, barrier func()) (*snapshot, string) {
	caller := uint64(q.start.wall / second)
	stable := false
	if p.terminal == "" {
		target, failure := p.readMarker()
		if failure == "" {
			failure = p.sample(q.start, caller)
		}
		if failure == "" && target != 0 {
			stable, failure = p.drain(target, barrier)
		}
		p.terminal = failure
	}
	if p.terminal != "" && p.terminal != unavailable {
		return nil, p.terminal
	}
	if failure := p.sample(q.end, caller); failure != "" {
		p.terminal = failure
		return nil, failure
	}
	if len(p.history) == 0 {
		return nil, unavailable
	}
	tip := &p.history[len(p.history)-1]
	if failure := p.age(tip); failure != "" {
		return nil, failure
	}
	if !stable || p.terminal != "" || uint64(p.tick)-p.probe > 6*second {
		return nil, unavailable
	}
	point := tip
	if q.point != nil {
		point = p.lookup(q.point)
		if point == nil {
			return nil, "FINALITY_REQUIRED"
		}
	}
	if q.saved != nil && p.lookup(q.saved) == nil {
		return nil, unavailable
	}
	for _, s := range []*snapshot{point, tip} {
		if failure := p.useAge(s, caller); failure != "" {
			return nil, failure
		}
	}
	return point, ""
}

func (p *pipePort) query(q pipeQuery, barrier func()) (state, forward, reverse string) {
	point, failure := p.view(q, barrier)
	if failure != "" {
		return failure, "-", "-"
	}
	tip := &p.history[len(p.history)-1]
	return "ACCEPT", p.path(point, tip, p.a, p.b), p.path(point, tip, p.b, p.a)
}
