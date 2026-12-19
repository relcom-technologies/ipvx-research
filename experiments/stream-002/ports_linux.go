//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Match the controller's CLOCK_MONOTONIC origin across worker processes.
func mono() uint64 {
	const clockMonotonic = 1
	var ts syscall.Timespec
	for {
		_, _, err := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0)
		if err == syscall.EINTR {
			continue
		}
		if err != 0 {
			panic(err)
		}
		return uint64(ts.Sec)*1_000_000 + uint64(ts.Nsec)/1000
	}
}

type portDigest struct {
	h      hash.Hash
	octets uint64
	length [2]byte
}

func (d *portDigest) add(raw []byte) {
	binary.BigEndian.PutUint16(d.length[:], uint16(len(raw)))
	d.h.Write(d.length[:])
	d.h.Write(raw)
	d.octets += uint64(len(raw))
}

// One worker owns the inherited full-duplex descriptor for its lifetime.
type Port struct {
	Peer           byte
	FD             int
	Send, Read     string
	out, in        Link
	tx, rx         uint64
	sent, received portDigest
	index          int
}

var errPort = errors.New("invalid bulk port or frame")
var bulkProtocol = binary.NativeEndian.Uint16([]byte{0x88, 0xb6})

const portWordBits = int(unsafe.Sizeof(syscall.FdSet{}.Bits[0])) * 8
const portFDLimit = portWordBits * len(syscall.FdSet{}.Bits)

func (p *Port) init(node byte) error {
	if p == nil || p.index != 0 || p.FD < 3 || p.FD >= portFDLimit || len(p.Send) != 64 || len(p.Read) != 64 || p.Send == p.Read {
		return errPort
	}
	out, in := Link{From: node, To: p.Peer}, Link{From: p.Peer, To: node}
	if _, err := hex.Decode(out.Key[:], []byte(p.Send)); err != nil || !out.valid() || hex.EncodeToString(out.Key[:]) != p.Send {
		return errPort
	}
	if _, err := hex.Decode(in.Key[:], []byte(p.Read)); err != nil || !in.valid() || hex.EncodeToString(in.Key[:]) != p.Read {
		return errPort
	}
	domain, err := syscall.GetsockoptInt(p.FD, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
	if err != nil || domain != syscall.AF_PACKET {
		return errPort
	}
	kind, err := syscall.GetsockoptInt(p.FD, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || kind != syscall.SOCK_RAW {
		return errPort
	}
	// Read only this expected interface. No netlink socket or new binding.
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/net/r%dp%d/ifindex", node, p.Peer))
	if err != nil {
		return err
	}
	index, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || index <= 0 {
		return errPort
	}
	addr, err := syscall.Getsockname(p.FD)
	ll, ok := addr.(*syscall.SockaddrLinklayer)
	if err != nil || !ok || ll.Ifindex != index || ll.Protocol != bulkProtocol {
		return errPort
	}
	if err = syscall.SetNonblock(p.FD, true); err != nil {
		return err
	}
	syscall.CloseOnExec(p.FD)
	p.out, p.in, p.index = out, in, index
	p.sent.h, p.received.h = sha256.New(), sha256.New()
	return nil
}

func waitPorts(ports []*Port, timeoutUS uint64) (*Port, error) {
	if len(ports) < 1 || len(ports) > 2 || timeoutUS > (math.MaxInt64-999)/1000 {
		return nil, errPort
	}
	var mask syscall.FdSet
	nfds := 0
	for _, p := range ports {
		if p == nil || p.index == 0 || p.FD < 3 || p.FD >= portFDLimit {
			return nil, errPort
		}
		word, bit := p.FD/portWordBits, p.FD%portWordBits
		if mask.Bits[word]&(1<<bit) != 0 {
			return nil, errPort
		}
		mask.Bits[word] |= 1 << bit
		nfds = max(nfds, p.FD+1)
	}
	start, left := mono(), timeoutUS
	for {
		ready := mask
		tv := syscall.NsecToTimeval(int64(left) * 1000)
		n, err := syscall.Select(nfds, &ready, nil, nil, &tv)
		if err == syscall.EINTR {
			// Select may modify both the timeout and descriptor mask.
			elapsed := mono() - start
			if elapsed >= timeoutUS {
				return nil, nil
			}
			left = timeoutUS - elapsed
			continue
		}
		if err != nil || n == 0 {
			return nil, err
		}
		for _, p := range ports {
			if ready.Bits[p.FD/portWordBits]&(1<<(p.FD%portWordBits)) != 0 {
				return p, nil
			}
		}
		return nil, errPort
	}
}

func portFrame(raw []byte, l Link) bool {
	return len(raw) >= wireMin && len(raw) <= wireMin+Chunk && [etherLen]byte(raw) == wireEthernet(l.From, l.To)
}

func (p *Port) send(raw []byte) error {
	return p.sendChecked(raw, nil)
}

func (p *Port) sendChecked(raw []byte, beforeWrite func()) error {
	if p == nil || p.index == 0 || !portFrame(raw, p.out) || p.tx == math.MaxUint64 {
		return errPort
	}
	for {
		// An interrupted write can outlive the sender's previous check.
		if beforeWrite != nil {
			beforeWrite()
		}
		n, err := syscall.Write(p.FD, raw)
		if err == syscall.EINTR && n <= 0 {
			continue
		}
		if err != nil {
			return err
		}
		if n != len(raw) {
			return io.ErrShortWrite
		}
		p.sent.add(raw)
		p.tx++
		return nil
	}
}

func (p *Port) receive(buf []byte) ([]byte, error) {
	if p == nil || p.index == 0 || len(buf) < 1515 || p.rx == math.MaxUint64 {
		return nil, errPort
	}
	for {
		n, addr, err := syscall.Recvfrom(p.FD, buf[:1515], syscall.MSG_TRUNC)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		ll, ok := addr.(*syscall.SockaddrLinklayer)
		if !ok || ll.Ifindex != p.index || ll.Protocol != bulkProtocol || ll.Pkttype != syscall.PACKET_HOST ||
			n < 0 || n > 1514 || !portFrame(buf[:n], p.in) {
			return nil, errPort
		}
		raw := buf[:n:n]
		p.received.add(raw)
		p.rx++
		return raw, nil
	}
}

func (p *Port) stats() map[string]any {
	return map[string]any{
		"peer": p.Peer, "tx": p.tx, "rx": p.rx,
		"tx_bytes": p.sent.octets, "rx_bytes": p.received.octets,
		"tx_sha256": hex.EncodeToString(p.sent.h.Sum(nil)),
		"rx_sha256": hex.EncodeToString(p.received.h.Sum(nil)),
	}
}
