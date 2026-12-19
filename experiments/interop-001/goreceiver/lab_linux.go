//go:build stacklab && linux

// Only inherit the test controller's pre-bound descriptors. There is
// deliberately no socket creation, interface discovery or dial path.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func number(s string) int {
	n, err := strconv.Atoi(s)
	demand(err == nil && n > 0, malformed)
	return n
}
func readLocal(path string) string {
	b, err := os.ReadFile(path)
	demand(err == nil, "local guard")
	return strings.TrimSpace(string(b))
}
func guardLab() {
	_, err := os.Stat("/.dockerenv")
	demand(err == nil, "container required")
	var stat syscall.Statfs_t
	demand(syscall.Statfs("/", &stat) == nil && stat.Flags&1 != 0, "read-only root required")
	entries := map[string]string{}
	for _, line := range strings.Split(readLocal("/proc/self/status"), "\n") {
		key, val, _ := strings.Cut(line, ":")
		entries[key] = strings.TrimSpace(val)
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		demand(entries[k] == "0000000000000000", "capabilities retained")
	}
	demand(entries["NoNewPrivs"] == "1" && entries["Seccomp"] == "2", "container restrictions")
}

type port struct{ fd, index int }
type ports map[int]port

func openPort(n, peer, fd int) port {
	return checkedPort(n, peer, fd, 0xb5)
}

func checkedPort(n, peer, fd int, suffix byte) port {
	demand(fd >= 3 && n >= 1 && n <= 4 && peer >= 1 && peer <= 5 && (peer == 5 || role(n) != role(peer)), auth)
	dev := device(n, peer)
	index := number(readLocal("/sys/class/net/" + dev + "/ifindex"))
	addr, err := syscall.Getsockname(fd)
	link, ok := addr.(*syscall.SockaddrLinklayer)
	demand(err == nil && ok && link.Ifindex == index && link.Protocol == binary.NativeEndian.Uint16([]byte{0x88, suffix}), auth)
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	demand(err == nil && kind == syscall.SOCK_RAW, auth)
	demand(syscall.SetNonblock(fd, false) == nil, auth)
	for _, opt := range []int{syscall.SO_RCVTIMEO, syscall.SO_SNDTIMEO} {
		demand(syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, opt, &syscall.Timeval{Sec: 3}) == nil, auth)
	}
	return port{fd, index}
}
func (p ports) recv(peer int) []byte {
	sock, ok := p[peer]
	demand(ok, auth)
	raw := make([]byte, 1515)
	n, addr, err := syscall.Recvfrom(sock.fd, raw, 0)
	link, good := addr.(*syscall.SockaddrLinklayer)
	demand(err == nil && good && n >= 60 && n <= 1514 && link.Ifindex == sock.index && link.Pkttype <= 1 && u16(raw[12:]) == 0x88b5, auth)
	return raw[:n]
}
func (p ports) send(peer int, raw []byte) int {
	sock, ok := p[peer]
	demand(ok && len(raw) >= 60 && len(raw) <= 1514 && u16(raw[12:]) == 0x88b5, auth)
	n, err := syscall.Write(sock.fd, raw)
	demand(err == nil && n == len(raw), "short send")
	return n
}

type command struct {
	Codec      string
	WindowLoss bool
	Renew256   bool
	Timed      bool
	Op         string
	Origin     int64
	Ms         uint64
	Peer, Size int
	Ticket     uint64
	Pins       []string
	Local      string
	Policy     *string
}

func (a *actor) handle(p ports, c command) (reply meta) {
	defer func() {
		if v := recover(); v != nil {
			code, ok := v.(labFailure)
			if !ok {
				panic(v)
			}
			reply = meta{"reject": string(code)}
		}
	}()
	var result any
	if c.Op == "send" {
		demand(a.ms == c.Ms, "TIME_UNTRUSTED")
	}
	a.advance(c.Ms)
	switch c.Op {
	case "pin":
		result = a.pin()
	case "provision":
		result = a.provision(c.Local)
	case "enroll":
		result = p.send(5, a.respond(p.recv(5)))
	case "update":
		result = a.install(p.recv(5), c.Pins)
	default:
		demand(a.view != nil, unavailable)
		switch c.Op {
		case "hello":
			result = a.hello(c.Peer)
		case "announce":
			result = a.announce(c.Peer, nil)
		case "send":
			q := a.take(c.Ticket)
			result = p.send(q.peer, q.raw)
		case "receive":
			result = a.receive(c.Peer, p.recv(c.Peer))
		case "start":
			result = a.start(c.Size)
		case "poll":
			result = a.poll()
		case "result":
			result = a.result()
		case "down":
			demand(c.Peer == 3 && readLocal("/sys/class/net/"+device(a.n, c.Peer)+"/carrier") == "0", auth)
			a.drop(c.Peer)
			demand(syscall.Close(p[c.Peer].fd) == nil, auth)
			delete(p, c.Peer)
		case "probe":
			data := []byte("revocation check")
			result = a.packet(5, data, messageID(data), sha256.Sum256(data))
		default:
			panic(labFailure("unknown command"))
		}
	}
	return meta{"result": result}
}

func main() {
	guardLab()
	demand(len(os.Args) == 5 || len(os.Args) == 8, malformed)
	n := number(os.Args[1])
	args := os.Args[2:]
	var side ports
	var fault string
	if len(args) == 6 {
		fault = args[0]
		side = ports{}
		first := 1
		if n <= 2 {
			first = 3
		}
		for i := range 2 {
			side[first+i] = checkedPort(n, first+i, number(args[i+2]), 0xb6)
		}
		args = []string{args[1], args[4], args[5]}
	}
	p := ports{5: openPort(n, 5, number(args[0]))}
	for _, pair := range args[1:] {
		peer, fd, ok := strings.Cut(pair, "=")
		demand(ok, malformed)
		k := number(peer)
		p[k] = openPort(n, k, number(fd))
	}
	demand(len(p) == 3, auth)
	a := newActor(n)
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 4096)
	out := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var c command
		d := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		d.DisallowUnknownFields()
		demand(d.Decode(&c) == nil, malformed)
		demand(c.Op == "provision" || c.Local == "", malformed)
		demand(c.Op == "go" || c.Policy == nil, malformed)
		demand(c.Pins == nil || (c.Op == "update" && !a.provisioned), auth)
		if c.Op == "go" {
			demand(c.Ms == 0 && !scanner.Scan() && scanner.Err() == nil, "command pipe")
			livePorts(a, p, c, out, side, fault)
			return
		}
		demand(out.Encode(a.handle(p, c)) == nil, "output")
	}
	demand(scanner.Err() == nil, "input")
}
