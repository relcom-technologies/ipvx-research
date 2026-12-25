package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	second      = 1_000_000_000
	unavailable = "STATE_UNAVAILABLE"
	conflict    = "STATE_CONFLICT"
	untrusted   = "TIME_UNTRUSTED"
	denied      = "POLICY_DENIED"
)

type id [32]byte

type node struct {
	Owner         [20]byte
	Epoch         uint64
	Sign, Crypt   id
	Status, Roles byte
}

type Rule struct {
	Source, Destination                    id
	Version, SourceEpoch, DestinationEpoch uint64
}

type edge struct {
	Rule
	Cost   uint32
	Size   uint16
	Mask   uint32
	Status byte
}

type connection struct {
	Rule
	Mask            uint32
	Hops            byte
	Size            uint16
	Status, Allowed byte
}

type snapshot struct {
	Checkpoint  [80]byte
	Nodes       [3]node
	Edges       [4]edge
	Connections [2]connection
}

type publication struct {
	Sequence, Probe, Issued uint64
	Status                  byte
	Snapshot                snapshot
}

type receiver struct {
	key                             ed25519.PublicKey
	prefix                          []byte
	index                           map[id]int
	a, b, router                    id
	seen                            bool
	tick, first, previous, greatest int64
	utc, sequence, probe            uint64
	history                         []snapshot
	terminal                        string
	permitEnd                       uint64 // zero only for pre-permit fixtures
}

func require(ok bool) {
	if !ok {
		fmt.Fprintln(os.Stderr, "invalid transcript")
		os.Exit(1)
	}
}

func field(s string, size int) []byte {
	require(len(s) == 2*size && s == strings.ToLower(s))
	b, err := hex.DecodeString(s)
	require(err == nil)
	return b
}

func optional(s string, size int) []byte {
	if s == "-" {
		return nil
	}
	return field(s, size)
}

func number(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	require(err == nil && n >= 0 && n <= 4_000_000_000_000_000_000 && strconv.FormatInt(n, 10) == s)
	return n
}

func setup(f []string) *receiver {
	require(len(f) == 12)
	p := &receiver{key: field(f[1], 32), index: make(map[id]int)}
	p.a, p.b, p.router = id{31: 1}, id{31: 2}, id{31: 3}
	if f[0] == "T" {
		p.b, p.router = p.router, p.b
	}
	h := sha256.New()
	h.Write([]byte("IPvX NET-001-L local state v1\x00"))
	h.Write(field(f[2], 32))
	rules := make(map[id]bool)
	for i, s := range f[3:] {
		v := id(field(s, 32))
		h.Write(v[:])
		if i < 3 {
			require(v == p.a || v == p.b || v == p.router)
			p.index[v] = i
		} else {
			require(!rules[v])
			rules[v] = true
		}
	}
	require(len(p.index) == 3)
	p.prefix = h.Sum([]byte("IPvX NET-001-L three receivers v1\x00"))
	return p
}

func (p *receiver) valid(s *snapshot) bool {
	for _, n := range s.Nodes {
		if n.Status > 2 || n.Status == 1 && (n.Roles < 1 || n.Roles > 3 ||
			n.Epoch == 0 || n.Owner == ([20]byte{}) || n.Sign == (id{}) || n.Crypt == (id{})) {
			return false
		}
	}
	validRule := func(r Rule, status byte) bool {
		_, src := p.index[r.Source]
		_, dst := p.index[r.Destination]
		return src && dst && r.Source != r.Destination && status <= 2
	}
	for _, e := range s.Edges {
		if !validRule(e.Rule, e.Status) {
			return false
		}
	}
	for _, k := range s.Connections {
		if !validRule(k.Rule, k.Status) || k.Allowed&0xf0 != 0 {
			return false
		}
	}
	return true
}

func (s *snapshot) timestamp() uint64 {
	return binary.BigEndian.Uint64(s.Checkpoint[72:])
}

func (p *receiver) age(s *snapshot) string {
	t := s.timestamp()
	if t > p.utc+5 {
		return untrusted
	}
	if max(p.utc, uint64((p.tick+p.greatest)/second)) > t+1800 {
		return "STATE_STALE"
	}
	return ""
}

func (p *receiver) admit(raw []byte) string {
	if !ed25519.Verify(p.key, append(p.prefix, raw[:977]...), raw[977:]) {
		return unavailable
	}
	var v publication
	require(binary.Read(bytes.NewReader(raw[:977]), binary.BigEndian, &v) == nil)
	if v.Sequence != p.sequence+1 {
		return conflict
	}
	if v.Status != 0 {
		// Only the permit exercise exposes specific signed refusals.
		// An error consumes no sequence number and carries no snapshot.
		codes := [...]string{"", unavailable, conflict, "STATE_STALE", untrusted, "FINALITY_REQUIRED"}
		if p.permitEnd == 0 || int(v.Status) >= len(codes) ||
			v.Probe != 0 || v.Issued != 0 || v.Snapshot != (snapshot{}) {
			return unavailable
		}
		return codes[v.Status]
	}
	if v.Probe < p.probe || v.Probe > uint64(p.tick) || v.Issued > p.utc+6 ||
		(v.Issued < p.utc && p.utc-v.Issued > 6) {
		return untrusted
	}
	if uint64(p.tick)-v.Probe > 6*second {
		return unavailable
	}
	s := &v.Snapshot
	if failure := p.age(s); failure != "" {
		return failure
	}
	if !p.valid(s) {
		return unavailable
	}
	distinct := true
	if n := len(p.history); n != 0 {
		last := &p.history[n-1]
		distinct = *s != *last
		if distinct && (bytes.Compare(s.Checkpoint[:8], last.Checkpoint[:8]) <= 0 ||
			s.timestamp() <= last.timestamp() || bytes.Equal(s.Checkpoint[8:40], last.Checkpoint[8:40])) {
			return conflict
		}
	}
	if distinct {
		if len(p.history) == 8 {
			p.history = p.history[1:]
		}
		p.history = append(p.history, *s)
	}
	p.sequence, p.probe = v.Sequence, v.Probe
	return ""
}

func (p *receiver) observe(tick, wall int64, marker, raw []byte) string {
	offset := wall - tick
	if !p.seen {
		p.seen, p.first, p.previous, p.greatest = true, offset, offset, offset
	}
	if tick < p.tick || offset < max(p.first, p.previous)-5*second ||
		offset > min(p.first, p.previous)+5*second {
		return untrusted
	}
	p.tick, p.utc = tick, uint64(wall/second)
	p.previous, p.greatest = offset, max(offset, p.greatest)
	if marker == nil {
		return ""
	}
	if !bytes.Equal(marker[:32], p.key) {
		return unavailable
	}
	m := binary.BigEndian.Uint64(marker[32:])
	if m == 0 || m < p.sequence {
		return conflict
	}
	if m == p.sequence && raw == nil {
		return ""
	}
	if m != p.sequence+1 || raw == nil {
		return unavailable
	}
	return p.admit(raw)
}

func (p *receiver) path(c, tip *snapshot, from, to id) string {
	for i, n := range c.Nodes {
		if n.Status != 1 || n != tip.Nodes[i] {
			return "KEY_REVOKED"
		}
	}
	if c.Nodes[p.index[p.router]].Roles&2 == 0 {
		return denied
	}
	usable := func(r Rule, status byte, mask uint32, size uint16) bool {
		return status == 1 && r.Version == 1 && mask&1 != 0 && size >= 208 &&
			r.SourceEpoch == c.Nodes[p.index[r.Source]].Epoch &&
			r.DestinationEpoch == c.Nodes[p.index[r.Destination]].Epoch
	}
	var selected *connection
	for i, k := range c.Connections {
		if k.Source == from && k.Destination == to {
			if selected != nil || k != tip.Connections[i] || k.Hops < 2 || !usable(k.Rule, k.Status, k.Mask, k.Size) {
				return denied
			}
			selected = &c.Connections[i]
		}
	}
	if selected == nil {
		return denied
	}
	var cost uint64
	for _, leg := range [][2]id{{from, p.router}, {p.router, to}} {
		found := false
		for i, e := range c.Edges {
			if e.Source == leg[0] && e.Destination == leg[1] {
				if found || e != tip.Edges[i] || selected.Allowed&(1<<i) == 0 || !usable(e.Rule, e.Status, e.Mask, e.Size) {
					return denied
				}
				found = true
				cost += uint64(e.Cost)
			}
		}
		if !found {
			return denied
		}
	}
	return "OK/" + strconv.FormatUint(cost, 10)
}

func (p *receiver) read(f []string) {
	require(len(f) == 6)
	tick, wall := number(f[1]), number(f[2])
	marker, raw, wanted := optional(f[3], 40), optional(f[4], 1041), optional(f[5], 80)
	if p.terminal == "" {
		p.terminal = p.observe(tick, wall, marker, raw)
	}
	failure := p.terminal
	var tip, c *snapshot
	if failure == "" && len(p.history) == 0 {
		failure = unavailable
	}
	if failure == "" {
		tip = &p.history[len(p.history)-1]
		failure = p.age(tip)
		if failure == "" && (marker == nil || uint64(tick)-p.probe > 6*second) {
			failure = unavailable
		}
	}
	if failure == "" {
		c = tip
		if wanted != nil {
			c = nil
			for i := range p.history {
				if p.history[i].Checkpoint == [80]byte(wanted) {
					c = &p.history[i]
					break
				}
			}
		}
		if c == nil {
			failure = "FINALITY_REQUIRED"
		} else {
			failure = p.age(c)
		}
	}
	if failure != "" {
		fmt.Println(failure, p.sequence, "-", "-")
		return
	}
	fmt.Println("ACCEPT", p.sequence, p.path(c, tip, p.a, p.b), p.path(c, tip, p.b, p.a))
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 4096)
	var p *receiver
	for {
		line, err := in.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return
		}
		require(err == nil)
		f := strings.Split(string(line[:len(line)-1]), " ")
		switch f[0] {
		case "S", "T":
			p = setup(f)
		case "R":
			require(p != nil)
			p.read(f)
		default:
			require(false)
		}
	}
}
