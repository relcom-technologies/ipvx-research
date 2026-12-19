//go:build stacklab && linux

// Direct Ethernet adapter for the two fixed ROUTE-009 test placements.
// No socket creation, interface enumeration, general packet input or dial path.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"syscall"
	"testing"
	"time"
)

type nineLabConfig struct {
	Node, Generation int
	Restart          bool
	Origin           int64
	FDs              []int
	Roster           [][]string
	// Only the receiving test shim uses this descriptor.
	Sender int
	Kind   byte
	Phase  string
}

type nineEthernet struct {
	*nineRouter
	cfg       nineLabConfig
	sockets   ports
	peers     []int
	events    [][]any
	held      []byte
	presented bool
}

func (l *nineEthernet) clock() uint64 {
	now := monotonicNS()/1000 - l.cfg.Origin
	demand(l.cfg.Origin > 0 && now >= 0 && now <= 27250000, "clock window")
	return uint64(now)
}

func (l *nineEthernet) event(at uint64, op string, args ...any) {
	demand(len(l.events) < 1024, "event bound")
	l.events = append(l.events, append([]any{at, op}, args...))
}

func (l *nineEthernet) attach() {
	c := l.cfg
	demand(c.Node == 7 || c.Node == 13, "placement")
	l.peers = []int{4, 13}
	if c.Node == 13 {
		l.peers = []int{7, 19}
	}
	demand(len(c.FDs) == 2 && c.FDs[0] != c.FDs[1], "expected two descriptor numbers")
	l.sockets = ports{}
	for j, peer := range l.peers {
		fd := c.FDs[j]
		demand(fd >= 3 && fd/64 < len(syscall.FdSet{}.Bits), "descriptor range")
		dev := fmt.Sprintf("/sys/class/net/r%dp%d/ifindex", c.Node, peer)
		ifindex := number(readLocal(dev))
		addr, err := syscall.Getsockname(fd)
		link, ok := addr.(*syscall.SockaddrLinklayer)
		demand(err == nil && ok && link.Ifindex == ifindex && link.Protocol == binary.NativeEndian.Uint16([]byte{0x88, 0xb5}), "fixture port")
		kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
		demand(err == nil && kind == syscall.SOCK_RAW, "port type")
		// The watchdog also uses this descriptor. Preserve its nonblocking mode.
		l.sockets[peer] = port{fd, ifindex}
	}
}

func (l *nineEthernet) short(raw []byte) bool {
	if raw[20] != 4 {
		return false
	}
	f, code := decode(raw, l.view.profile)
	success(code)
	return len(f.path) == 1 && f.seq == 1 && f.expires == f.issued+2
}

func (l *nineEthernet) present() {
	peer := l.cfg.Sender
	before := l.snapshot()
	ready := l.ready()
	key := fiveHash(l.held)
	at := l.clock()
	l.event(at, "resume", peer, key)
	r := l.step(nineEvent{Op: "rx", US: at, Peer: peer, Frame: hx(l.held)})
	demand(r.Disposition == "superseded" && r.Code == "" && len(r.Frames) == 0 && r.Ready == ready && maps.Equal(before, l.snapshot()), "late reply changed live link")
	l.event(l.clock(), r.Disposition, peer, key)
	l.held = nil
	l.presented = true
}

func (l *nineEthernet) emit(result nineResult) {
	for _, tx := range result.Frames {
		raw := unhex(tx.Frame)
		key := fiveHash(raw)
		l.event(l.clock(), "tx", tx.Peer, key)
		l.sockets.send(tx.Peer, raw)
		if l.held == nil || tx.Peer != l.cfg.Sender {
			continue
		}
		if (l.cfg.Phase == "pending" && raw[20] == l.cfg.Kind-1) ||
			(l.cfg.Phase == "installed" && l.cfg.Kind == 3 && l.short(raw)) {
			l.present()
		}
	}
}

func (l *nineEthernet) accept(peer int) {
	raw := l.sockets.recv(peer)
	at := l.clock()
	demand(bytes.Equal(raw[6:12], mac(peer)), "fixture source")
	key := fiveHash(raw)
	l.event(at, "rx", peer, key)
	if !l.presented && l.held == nil && at >= 13600000 && peer == l.cfg.Sender && raw[20] == l.cfg.Kind {
		l.held = bytes.Clone(raw)
		l.event(l.clock(), "defer", peer, key)
		return
	}
	result := l.step(nineEvent{Op: "rx", US: at, Peer: peer, Frame: hx(raw)})
	switch result.Disposition {
	case "":
		demand(result.Code == "", "unexpected code")
	case "reject":
		demand(len(result.Frames) == 0 && (result.Code == denied || result.Code == auth), "wrong rejection")
		l.event(l.clock(), "reject", peer, key, result.Code)
	case "prefer", "hold":
		demand(len(result.Frames) == 0 && result.Code == "", "unexpected output")
		l.event(l.clock(), result.Disposition, peer, key)
	default:
		panic("unexpected ordinary arrival")
	}
	l.emit(result)
	if l.held != nil && peer == l.cfg.Sender && l.cfg.Phase == "installed" && l.cfg.Kind == 2 && l.short(raw) {
		l.present()
	}
}

// Run local timers on CLOCK_MONOTONIC. As in node7, both recovery
// probes must leave before the process starts reading queued ingress.
func (l *nineEthernet) run(t *testing.T, crash bool) {
	at := l.clock()
	l.event(at, "boot", l.cfg.Generation)
	l.step(nineEvent{Op: "boot", US: at})
	probe, stop := at+100000, uint64(27000000)
	if crash {
		stop = 13600000
	}
	if l.recovering {
		probe = at + 400000
		for now := l.clock(); now < probe; now = l.clock() {
			time.Sleep(time.Duration(probe-now) * time.Microsecond)
		}
	}
	for {
		now := l.clock()
		if now >= stop {
			break
		}
		due := stop
		for _, peer := range l.peers {
			if l.probeDue(peer) {
				due = min(due, probe)
			}
		}
		if now >= due {
			demand(now-probe <= 250000, "late probe")
			for _, peer := range l.peers {
				if l.probeDue(peer) {
					l.emit(l.step(nineEvent{Op: "hello", US: l.clock(), Peer: peer}))
				}
			}
			probe += 3200000
			continue
		}
		var set syscall.FdSet
		high := 0
		for _, s := range l.sockets {
			set.Bits[s.fd/64] |= 1 << uint(s.fd%64)
			high = max(high, s.fd+1)
		}
		wait := syscall.NsecToTimeval(int64(due-now) * 1000)
		_, err := syscall.Select(high, &set, nil, nil, &wait)
		if err == syscall.EINTR {
			continue
		}
		demand(err == nil, "fixture select")
		for _, peer := range l.peers {
			fd := l.sockets[peer].fd
			if set.Bits[fd/64]&(1<<uint(fd%64)) != 0 {
				l.accept(peer)
			}
		}
	}
	l.finished(t)
	demand(l.held == nil && l.presented == (l.cfg.Sender != 0 && !crash), "incorrect delay coverage")
	op := "finish"
	if crash {
		op = "halt"
	}
	l.event(l.clock(), op, l.cfg.Generation)
}

func nineSave(path string, value []byte) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	demand(err == nil, "create evidence")
	n, err := f.Write(value)
	demand(err == nil && n == len(value) && f.Sync() == nil && f.Close() == nil, "write evidence")
}

func TestRouteNineEthernetChild(t *testing.T) {
	if os.Getenv("IPVX_ROUTE_NINE_ETHERNET") != "1" {
		return
	}
	guardLab()
	var c nineLabConfig
	b, err := os.ReadFile("start.json")
	demand(err == nil && len(b) < 16384 && json.Unmarshal(b, &c) == nil && len(c.Roster) == 42, "local start")
	demand(c.Generation == 0 || (c.Generation == 1 && c.Restart), "generation")
	if c.Sender != 0 {
		demand(c.Sender == 20-c.Node && (c.Kind == 2 || c.Kind == 3) && (c.Phase == "pending" || c.Phase == "installed"), "delay descriptor")
	} else {
		demand(c.Kind == 0 && c.Phase == "", "empty delay descriptor")
	}
	l := &nineEthernet{cfg: c}
	l.attach()
	keys, checkpoint, err := loadNineRecord()
	demand(err == nil, "private lab record")
	local := &actor{n: c.Node, key: keys.key, public: keys.public}
	a := &nineRouter{nineLinks: &nineLinks{actor: local}, left: l.peers[:1], right: l.peers[1:]}
	if c.Generation == 1 {
		a.checkpoint = checkpoint
	}
	a.boot(t, c.Roster, c.Generation == 1)
	a.checkEmpty(t)
	demand(bytes.Equal(a.checkpoint, checkpoint), "wrong synthetic checkpoint")
	l.nineRouter = a
	crash := c.Restart && c.Generation == 0
	l.run(t, crash)
	segment := fiveJSON(l.events)
	exe, err := os.Executable()
	demand(err == nil && exe == "/opt/lab/bin/nine", "fixture executable")
	binary, err := os.ReadFile(exe)
	demand(err == nil, "executable digest")
	changes := a.transitions
	receipt := map[string]any{
		"node": c.Node, "generation": c.Generation, "checkpoint": hx(checkpoint),
		"events_sha256": fiveHash(segment), "executable_sha256": fiveHash(binary),
		"counters": map[string]any{"counts": a.counts, "boots": changes.Boots, "installs": changes.Installs, "replacements": changes.Replacements, "direct": changes.Direct},
	}
	receipt["signature"] = hx(ed25519.Sign(a.key, append([]byte("IPvX/ROUTE-009/go-receipt\x00"), fiveJSON(receipt)...)))
	nineSave(fmt.Sprintf("/tmp/go-%d.json", c.Generation), append(fiveJSON(receipt), '\n'))
	nineSave(fmt.Sprintf("/tmp/router-%d-%d.json", c.Node, c.Generation), segment)
	if crash {
		demand(syscall.Kill(os.Getpid(), syscall.SIGKILL) == nil, "fixture stop")
		panic("child survived")
	}
}
