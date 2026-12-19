//go:build stacklab && linux

package main

import (
	"bytes"
	"encoding/json"
	"syscall"
	"unsafe"
)

// Use the same Linux CLOCK_MONOTONIC epoch as the Python actors and
// supervisor. Go's process-local time.Since origin cannot be shared.
func monotonicNS() int64 {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&ts)), 0)
	demand(errno == 0, "CLOCK_MONOTONIC")
	return ts.Nano()
}

func cpuMicros() int64 {
	var usage syscall.Rusage
	demand(syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil, "process CPU")
	return (usage.Utime.Nano() + usage.Stime.Nano()) / 1000
}

func (p ports) enableSide(l *liveLoop, fault string) {
	write := func(peer int, body []byte) {
		wire := append(append(append(mac(peer), mac(l.n)...), 0x88, 0xb6), body...)
		n, err := syscall.Write(p[peer].fd, wire)
		demand(err == nil && n == 146, "READY send")
	}
	poll := func(peer int) []byte {
		sock := p[peer]
		var raw [147]byte
		n, addr, err := syscall.Recvfrom(sock.fd, raw[:], syscall.MSG_DONTWAIT)
		if err == syscall.EAGAIN || err == syscall.EINTR {
			return nil
		}
		demand(err == nil, "READY descriptor")
		link, ok := addr.(*syscall.SockaddrLinklayer)
		if n != 146 || !ok || link.Ifindex != sock.index || link.Pkttype != 0 ||
			!bytes.Equal(raw[:6], mac(l.n)) || !bytes.Equal(raw[6:12], mac(peer)) || u16(raw[12:]) != 0x88b6 {
			return nil
		}
		return raw[14:n]
	}
	l.enableReady(fault, write, poll)
}

func livePorts(a *actor, p ports, c command, out *json.Encoder, side ports, fault string) {
	started := cpuMicros()
	origin := c.Origin
	elapsed := func() int64 {
		now := monotonicNS()
		demand(origin > 0 && now >= origin && now-origin < 60000000000, "TIME_UNTRUSTED")
		return (now - origin) / 1000
	}
	emit := func(m meta) { demand(out.Encode(m) == nil, "output") }
	l := activate(a, c.Size, elapsed, func(q queued) { p.send(q.peer, q.raw) }, emit)
	if c.WindowLoss {
		l.enableWindowLoss()
	}
	if c.Timed {
		demand(c.Codec == "" && side == nil && !c.Renew256, invalid)
		l.enableTimed()
	}
	if c.Policy != nil {
		l.enableRotation(*c.Policy)
	}
	if c.Renew256 {
		demand(c.Codec == "" && side == nil, invalid)
		l.renewEvery256()
	}
	if c.Codec != "" {
		l.enableCodec(c.Codec)
	}
	if side != nil {
		side.enableSide(l, fault)
	}
	for {
		var set syscall.FdSet
		high := 0
		for peer, sock := range p {
			if peer != 5 && a.links[peer] == nil {
				continue
			}
			fd := sock.fd
			demand(fd >= 3 && fd/64 < len(set.Bits), auth)
			set.Bits[fd/64] |= 1 << uint(fd%64)
			high = max(high, fd+1)
		}
		timeout := syscall.Timeval{Usec: 8000}
		if a.stream != nil && a.stream.sender && !l.paused && len(a.stream.sent) == 0 {
			timeout.Usec = 2000
		}
		_, err := syscall.Select(high, &set, nil, nil, &timeout)
		a.advance(uint64(elapsed() / 1000))
		if err == syscall.EINTR {
			continue
		}
		demand(err == nil, "link wait")
		if a.n <= 2 && a.links[3] != nil {
			flag := readLocal("/sys/class/net/" + device(a.n, 3) + "/carrier")
			demand(flag == "0" || flag == "1", "unknown carrier")
			if flag == "0" {
				l.exclude("carrier")
			}
		}
		for _, peer := range []int{5, 1, 2, 3, 4} {
			sock, ok := p[peer]
			if !ok || (peer != 5 && a.links[peer] == nil) || set.Bits[sock.fd/64]&(1<<uint(sock.fd%64)) == 0 {
				continue
			}
			var done bool
			if peer == 5 {
				done = l.update(p.recv(peer))
			} else {
				done = l.traffic(peer, p.recv(peer))
			}
			if done {
				if l.ready != nil {
					l.events["cpu_us"] = cpuMicros() - started
					l.events["encoded_tx"], l.events["encoded_rx"] = l.ready.sent, l.ready.received
				}
				if l.codec != nil {
					l.events["cpu_us"] = cpuMicros() - started
					l.events["encoded_tx"], l.events["encoded_rx"] = l.codec.sent, l.codec.got
				}
				emit(meta{"result": l.events})
				return
			}
			if peer == 5 {
				break
			}
		}
		l.tick()
	}
}
