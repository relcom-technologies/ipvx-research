// Linux worker for a single authorized participant in the private lab.
package main

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

type lane struct {
	ID                 int
	Nodes              []int
	Context, Data, Ack string
	Ports              []*Port
	index              int
	ctx                [32]byte
	enc, ack           cipher.AEAD
	until              atomic.Uint64
}

type config struct {
	Node, Source  int
	Total, Origin uint64
	// Distinguish an omitted field from an empty or null value on a relay.
	Expected json.RawMessage `json:"Hash"`
	Seed     json.RawMessage
	Lanes    []*lane
	// Only the lab relay receives a fault injection instruction.
	FaultValue json.RawMessage `json:"Fault"`
	// Endpoint behavior profile, independent of the chosen fault.
	Profile string
	// STREAM-004 pins the initial policy and both OPEN contexts locally.
	Base, Public, Initial string
	Pair                  []string
}

type renewal struct {
	ID    int
	Until uint64
}

type sample struct {
	US  uint64 `json:"us"`
	Raw []byte `json:"raw"`
}

type result struct {
	User      int64             `json:"user_us"`
	System    int64             `json:"system_us"`
	RSS       int64             `json:"rss_kib"`
	Node      int               `json:"node"`
	Status    string            `json:"status"`
	Digest    string            `json:"digest,omitempty"`
	Start     uint64            `json:"start_us"`
	End       uint64            `json:"end_us"`
	Bytes     uint64            `json:"bytes"`
	Duplicate uint64            `json:"duplicates"`
	Events    map[string]uint64 `json:"events"`
	Ports     []map[string]any  `json:"ports"`
	Samples   []sample          `json:"samples"`
	Groups    [][7]uint64       `json:"groups,omitempty"`
}

type actor struct {
	config
	log         result
	stop        atomic.Bool
	links       [2]*lane
	ports       []*Port
	Hash, Fault string
	checksum    [32]byte
	seed        fileSeed
	sink        *Sink
	buf         [1515]byte
}

func demand(ok bool, why string) {
	if !ok {
		panic(why)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func readDigest(s string) [32]byte {
	b, e := hex.DecodeString(s)
	demand(e == nil && len(b) == 32 && hex.EncodeToString(b) == s, "invalid 32-byte value")
	return [32]byte(b)
}

func readKey(s string) [32]byte {
	b := readDigest(s)
	demand(b != [32]byte{}, "invalid key or context")
	return b
}

func (a *actor) now() uint64 {
	n := mono()
	demand(n >= a.Origin && n-a.Origin < 195000000, "session time")
	return n - a.Origin
}

func (a *actor) canResume() bool { return a.Profile == "STREAM-003" || a.Profile == "STREAM-007" }

func (a *actor) fileObject() bool {
	return a.Profile == "STREAM-007" || a.Profile == "STREAM-010" || a.Profile == "STREAM-020"
}

func (a *actor) setupObject() {
	if a.FaultValue != nil {
		demand(a.Profile != "STREAM-010", "unexpected fault field")
		must(json.Unmarshal(a.FaultValue, &a.Fault))
	}
	demand(a.Fault == "" || a.Node == 7, "unexpected fault instruction")
	demand(a.Total >= 40961 && a.Total <= wireLimit && a.Source >= 1 && a.Source <= 2 && a.Node >= 1 && a.Node <= 42, "config")
	if !a.fileObject() {
		demand(a.Profile == "" || a.Profile == "STREAM-003" && a.Node == 1 ||
			(a.Profile == "STREAM-004" || a.Profile == "STREAM-005") && a.Fault == "", "unexpected endpoint profile")
		demand(a.Seed == nil, "unexpected generator seed")
		must(json.Unmarshal(a.Expected, &a.Hash))
		a.checksum = readKey(a.Hash)
		return
	}

	// IXO3 supplies the actual digest only to the two endpoints. Python owns node 2.
	demand(a.Node != 2, "unexpected Go file endpoint")
	if a.Profile == "STREAM-020" {
		demand(a.Total == 706561 || a.Total == wireLimit, "STREAM-020 object")
		if a.Node == 7 {
			demand(a.Fault == "control" || a.Fault == "prefix7" || a.Fault == "ackgroup", "STREAM-020 fault")
		} else {
			demand(a.FaultValue == nil, "unexpected STREAM-020 fault field")
		}
	} else if a.Profile == "STREAM-010" {
		demand(a.Total == 40961 && a.Fault == "", "STREAM-010 object")
	} else {
		demand(a.Total == 40961 || a.Total == wireLimit, "STREAM-007 worker")
		demand(a.Node != 7 || a.Fault == "prefix7" || a.Fault == "final", "STREAM-007 fault")
	}
	if a.Node > 2 {
		demand(a.Expected == nil && a.Seed == nil, "unexpected transit metadata")
		return
	}
	must(json.Unmarshal(a.Expected, &a.Hash))
	a.checksum = readDigest(a.Hash)
	if a.Node == a.Source {
		var seed string
		must(json.Unmarshal(a.Seed, &seed))
		b, err := hex.DecodeString(seed)
		demand(err == nil && len(b) == len(a.seed) && hex.EncodeToString(b) == seed, "invalid generator seed")
		a.seed = fileSeed(b)
	} else {
		demand(a.Seed == nil, "unexpected receiver seed")
	}
}

func (a *actor) verifySource() {
	digest := ObjectDigest
	if a.fileObject() {
		digest = a.seed.digest
	}
	demand(digest(a.Total) == a.checksum, "source digest")
	a.log.Digest = a.Hash
}

func (a *actor) fillBatch(data []byte, first uint64) {
	if a.fileObject() {
		a.seed.fill(data, first)
	} else {
		Fill(data, first)
	}
}

func (a *actor) setup() {
	a.setupObject()
	a.log.Node = a.Node
	a.log.Events = make(map[string]uint64)
	if a.Profile == "STREAM-020" {
		a.log.Samples = []sample{}
	}
	for _, l := range a.Lanes {
		demand(l.ID >= 0 && l.ID <= 1 && a.links[l.ID] == nil && len(l.Nodes) == 8 && l.Nodes[0] == a.Source && l.Nodes[7] == 3-a.Source, "lane")
		a.links[l.ID] = l
		l.ctx = readKey(l.Context)
		visited := map[int]bool{}
		for i, node := range l.Nodes {
			demand(node >= 1 && node <= 42 && !visited[node], "node")
			visited[node] = true
			if node == a.Node {
				l.index = i
			}
		}
		demand(visited[a.Node], "off path")
		if a.Node <= 2 {
			demand(len(l.Ports) == 1 && l.Data != l.Ack, "endpoint keys")
			var e error
			l.enc, e = AEAD(readKey(l.Data))
			must(e)
			l.ack, e = AEAD(readKey(l.Ack))
			must(e)
		} else {
			demand(len(l.Ports) == 2 && l.Data == "" && l.Ack == "", "transit keys")
		}
		for k, p := range l.Ports {
			peer := l.index - 1 + 2*k
			if l.index == 0 {
				peer = 1
			}
			demand(int(p.Peer) == l.Nodes[peer], "neighbor")
			must(p.init(byte(a.Node)))
			a.ports = append(a.ports, p)
		}
	}
	demand(len(a.ports) == 2 && a.ports[0].FD != a.ports[1].FD, "links")
	if a.Node <= 2 {
		demand(a.links[0] != nil && a.links[1] != nil && a.links[0].ctx != a.links[1].ctx, "pair")
		for _, n := range a.links[0].Nodes[1:7] {
			for _, v := range a.links[1].Nodes[1:7] {
				demand(n != v, "shared transit")
			}
		}
		if a.Node == a.Source {
			a.verifySource()
		} else {
			var err error
			a.sink, err = NewSink("/tmp/received.bin", a.Total, a.checksum)
			must(err)
		}
	}
}

// The driver supplies the locally verified renewal deadline over an
// inherited control pipe. A grant cannot extend any earlier session.
func (a *actor) renew(u renewal) {
	demand(u.ID >= 0 && u.ID <= 1 && a.links[u.ID] != nil, "invalid grant lane")
	l := a.links[u.ID]
	now := a.now()
	demand(grantAllowed(l.until.Load(), now, u.Until), "invalid grant")
	l.until.Store(u.Until)
}

func (a *actor) watch(d *json.Decoder) {
	for {
		var u renewal
		must(d.Decode(&u))
		if u.ID == -1 {
			a.stop.Store(true)
			return
		}
		a.renew(u)
	}
}

func (a *actor) check(l *lane) {
	demand(!a.stop.Load() && a.now() < l.until.Load(), "lease expired or stopped")
}

// A batch comprises eight chunks or the remaining tail.
const batch = 8 * Chunk

func (a *actor) cut() uint64 {
	if a.Profile == "STREAM-020" {
		return a.Total / 2 / group20 * group20
	}
	return a.Total / (2 * batch) * batch
}
func (a *actor) sample(r Record, raw []byte) {
	if a.Profile == "STREAM-020" {
		if a.capture20(r.First) {
			demand(len(a.log.Samples) < 1024, "STREAM-020 sample bound")
			a.log.Samples = append(a.log.Samples, sample{a.now(), bytes.Clone(raw)})
		}
		return
	}
	if a.Total <= 65536 || r.First == 0 || r.First == a.cut() || r.First+batch == a.cut() || r.First+batch >= a.Total {
		demand(len(a.log.Samples) < 100, "sample bound")
		a.log.Samples = append(a.log.Samples, sample{a.now(), bytes.Clone(raw)})
	}
}

func (a *actor) wait(ports []*Port, due uint64) *Port {
	for !a.stop.Load() {
		now := a.now()
		if now >= due {
			return nil
		}
		p, err := waitPorts(ports, min(50000, due-now))
		must(err)
		if p != nil {
			return p
		}
	}
	return nil
}

func (a *actor) read(l *lane, p *Port, kind, hop byte) (Record, []byte) {
	raw, err := p.receive(a.buf[:])
	must(err)
	a.check(l)
	r, err := Check(raw, p.in, l.ctx, kind, hop, p.rx, a.Total)
	must(err)
	a.sample(r, raw)
	return r, raw
}

func (a *actor) write(l *lane, p *Port, raw []byte) {
	a.check(l)
	must(p.send(raw))
}

func (a *actor) relay() string {
	if a.Profile == "STREAM-020" {
		return a.relay20()
	}
	l := a.Lanes[0]
	for {
		p := a.wait(a.ports, 190000000)
		if p == nil {
			demand(a.stop.Load(), "relay expiry")
			return "stopped"
		}
		kind, hop, out := byte(1), byte(l.index-1), l.Ports[1]
		if p == out {
			kind, hop, out = 2, byte(6-l.index), l.Ports[0]
		}
		r, raw := a.read(l, p, kind, hop)
		if a.Node == 7 && a.inject(r) {
			// Reap this worker after it has consumed the remaining DATA
			// or the complete reverse ACK. No held frame is forwarded.
			a.log.Events["hold"] = a.now()
			for i := (r.Offset-r.First)/Chunk + 1; kind == 1 && i < uint64(r.Count); i++ {
				demand(a.wait([]*Port{p}, a.now()+500000) == p, "partial hold")
				part, _ := a.read(l, p, kind, hop)
				demand(part.First == r.First && part.Offset == r.First+i*Chunk && part.Count == r.Count, "hold order")
			}
			a.log.Events["held"] = a.now()
			return "held"
		}
		must(Forward(raw, out.out, out.tx+1))
		a.write(l, out, raw)
	}
}

// Sample after sealing DATA or validating an ACK. A frame ready at the
// socket can still miss the deadline while the sender authenticates it.
func (a *actor) checkSender(l *lane, due uint64) uint64 {
	now := a.now()
	demand(!a.stop.Load() && senderAllowed(now, due, l.until.Load()), "sender deadline, expiry or stop")
	return now
}

func (a *actor) source() string {
	if a.Profile == "STREAM-020" {
		return a.source20()
	}
	l := a.links[0]
	var page [batch]byte
	for pos := uint64(0); pos < a.Total; {
		count := uint16(min(8, (a.Total-pos+Chunk-1)/Chunk))
		end := min(a.Total, pos+batch)
		start := a.now()
		due, recovery := ackDeadlines(start, end == a.Total)
		// Generate once per batch. A retry seals the same bytes on the other lane.
		data := page[:end-pos]
		a.fillBatch(data, pos)
		for attempt := 0; attempt < 2; attempt++ {
			p := l.Ports[0]
			for at := pos; at < end; at += Chunk {
				plain := data[at-pos : min(at+Chunk, end)-pos]
				r := Record{Kind: 1, Count: count, First: pos, Offset: at, Seq: p.tx + 1, Context: l.ctx}
				raw, e := Seal(l.enc, p.out, r, plain, a.Total)
				must(e)
				must(p.sendChecked(raw, func() { a.checkSender(l, due) }))
			}
			if a.wait([]*Port{p}, due) == nil {
				demand(attempt == 0 && l.ID == 0 && (end < a.Total || a.canResume()), "receipt timeout")
				now := a.now()
				demand(now >= due && senderAllowed(now, recovery, a.links[1].until.Load()), "timeout boundary")
				a.log.Events["attempt"] = start
				a.log.Events["retry"] = now
				a.log.Events["offset"] = pos
				l, due = a.links[1], recovery
				continue
			}
			ack, raw := a.read(l, p, 2, 6)
			demand(ack.First == pos && ack.Offset == end && ack.Count == count, "wrong ack")
			body, e := Open(l.ack, raw)
			must(e)
			if end == a.Total {
				demand(bytes.Equal(body, a.checksum[:]), "final digest")
			} else {
				demand(len(body) == 0, "ack content")
			}
			now := a.checkSender(l, due)
			if attempt == 1 {
				a.log.Events["recovered"] = now
			}
			pos = end
			a.log.Bytes = end
			break
		}
	}
	demand(l.ID == 1 || a.canResume(), "missing failure")
	return "sent"
}

func (a *actor) destination() string {
	if a.Profile == "STREAM-020" {
		return a.destination20()
	}
	if a.canResume() {
		return a.resumable()
	}
	seenBackup := false
	for a.sink.Next() < a.Total {
		p := a.wait(a.ports, a.now()+5000000)
		demand(p != nil, "missing data")
		l := a.links[0]
		if p == a.links[1].Ports[0] {
			l = a.links[1]
			seenBackup = true
		}
		demand(!seenBackup || l.ID == 1, "unexpected path change")
		r, raw := a.read(l, p, 1, 6)
		demand(r.First == a.sink.Next() && r.Offset == r.First &&
			uint64(r.Count) == min(8, (a.Total-r.First+Chunk-1)/Chunk), "batch start")
		for i := uint16(0); i < r.Count; i++ {
			if i > 0 {
				demand(a.wait([]*Port{p}, a.now()+1000000) == p, "short batch")
				var part Record
				part, raw = a.read(l, p, 1, 6)
				demand(part.First == r.First && part.Count == r.Count && part.Offset == a.sink.Next(), "batch order")
			}
			plain, e := Open(l.enc, raw)
			must(e)
			a.check(l)
			duplicate, e := a.sink.Write(a.sink.Next(), plain)
			must(e)
			if duplicate {
				a.log.Duplicate++
			}
		}
		a.log.Bytes = a.sink.Next()
		var body []byte
		if a.log.Bytes == a.Total {
			sum, e := a.sink.Finish()
			must(e)
			body = sum[:]
			a.log.Digest = hex.EncodeToString(body)
		}
		ack := Record{Kind: 2, Count: r.Count, First: r.First, Offset: a.log.Bytes, Seq: p.tx + 1, Context: l.ctx}
		out, e := Seal(l.ack, p.out, ack, body, a.Total)
		must(e)
		a.write(l, p, out)
	}
	demand(seenBackup, "missing backup data")
	must(a.sink.Close())
	return "received"
}

func (a *actor) save() {
	a.log.End = a.now()
	var usage syscall.Rusage
	must(syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
	a.log.User = usage.Utime.Sec*1000000 + usage.Utime.Usec
	a.log.System = usage.Stime.Sec*1000000 + usage.Stime.Usec
	a.log.RSS = usage.Maxrss
	for _, p := range a.ports {
		a.log.Ports = append(a.log.Ports, p.stats())
	}
	f, e := os.OpenFile(fmt.Sprintf("/tmp/node-%d.json", a.Node), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	must(e)
	must(json.NewEncoder(f).Encode(a.log))
	must(f.Close())
}

func main() {
	demand(os.Getuid() == 0 && len(os.Args) == 1, "lab runner only")
	flags, err := os.ReadFile("/proc/self/status")
	must(err)
	for _, name := range []string{"CapEff", "CapPrm", "CapInh"} {
		demand(bytes.Contains(flags, []byte(name+":\t0000000000000000\n")), "inherited privileges")
	}
	demand(bytes.Contains(flags, []byte("NoNewPrivs:\t1\n")), "privilege boundary")
	d := json.NewDecoder(os.Stdin)
	d.DisallowUnknownFields()
	a := new(actor)
	must(d.Decode(&a.config))
	a.setup()
	if a.Profile == "STREAM-004" || a.Profile == "STREAM-005" || a.Profile == "STREAM-010" {
		a.revocationTrial(d)
		return
	}
	fmt.Println("READY")
	for range a.Lanes {
		var u renewal
		must(d.Decode(&u))
		a.renew(u)
	}
	for _, l := range a.Lanes {
		a.check(l)
	}
	go a.watch(d)
	a.log.Start = a.now()
	switch a.Node {
	case a.Source:
		a.log.Status = a.source()
	case 3 - a.Source:
		a.log.Status = a.destination()
	default:
		a.log.Status = a.relay()
	}
	a.save()
	fmt.Println(a.log.Status)
	if a.log.Status == "held" {
		// Wait for the supervisor to stop this isolated test task.
		for {
			time.Sleep(time.Second)
		}
	}
}
