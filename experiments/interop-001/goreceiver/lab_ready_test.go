//go:build stacklab

// COMPACT-003. The optional control lane is an in-memory test queue only.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readyBody(tag id, raw []byte) []byte {
	return addID(addID([]byte("IXA1"), tag), sha256.Sum256(raw))
}

func readyInput(b []byte) []byte {
	return append([]byte("IPvX/COMPACT-003/ready\x00"), b...)
}

type pendingSeed struct {
	body    []byte
	started uint64
	checks  int
	enabled bool
}

func (s *pendingSeed) accept(record, key []byte, ms uint64) bool {
	if s == nil || ms < s.started || ms-s.started >= 1000 || s.enabled ||
		s.checks >= 3 || len(record) != 132 || !bytes.Equal(record[:68], s.body) {
		return false
	}
	s.checks++
	s.enabled = ed25519.Verify(key, readyInput(s.body), record[68:])
	return s.enabled
}

type cachedSeed struct {
	ctx     compactContext
	started uint64
}

// A lane owns the two ends of one direction under a fixed handshake.
type readyLane struct {
	src, dst     *actor
	sid          id
	send, listen bool
	pending      map[id]*pendingSeed
	cache        map[id]cachedSeed
}

func newLane(src, dst *actor, send, listen bool) *readyLane {
	return &readyLane{src, dst, src.links[dst.n].id, send, listen, map[id]*pendingSeed{}, map[id]cachedSeed{}}
}

func (l *readyLane) valid(local *actor, peer int) bool {
	link := local.links[peer]
	return link != nil && link.id == l.sid && l.sid != (id{}) && !local.stopped
}

func (l *readyLane) encode(raw []byte, force bool) []byte {
	demand(l.valid(l.src, l.dst.n), unavailable)
	f, code := decode(raw, l.src.view.profile)
	success(code)
	demand((f.kind == 5 || f.kind == 6) && f.session == l.sid && bytes.Equal(f.srcMAC, mac(l.src.n)) && bytes.Equal(f.dstMAC, mac(l.dst.n)), auth)
	if !l.send {
		return raw
	}
	c := contextFor(f)
	seed := l.pending[c.key]
	if seed == nil {
		if len(l.pending) < 64 {
			l.pending[c.key] = &pendingSeed{body: readyBody(c.key, raw), started: l.src.ms}
		}
		return raw
	}
	if !force && seed.enabled && l.src.ms >= seed.started && l.src.ms-seed.started < 300000 {
		return append(bytes.Clone(raw[:14]), c.pack(f)...)
	}
	return raw
}

func (l *readyLane) receive(raw []byte) (meta, []byte) {
	demand(l.valid(l.dst, l.src.n) && len(raw) >= 18 && len(raw) <= 1514, malformed)
	if string(raw[14:18]) == "IXC1" {
		demand(l.listen && len(raw) >= 346, malformed)
		seed, ok := l.cache[id(raw[18:])]
		demand(ok && l.dst.ms >= seed.started && l.dst.ms-seed.started < 300000, unavailable)
		full := append(bytes.Clone(raw[:14]), seed.ctx.expand(raw[14:])...)
		return l.dst.receive(l.src.n, full), nil
	}
	f, code := decode(raw, l.dst.view.profile)
	success(code)
	demand((f.kind == 5 || f.kind == 6) && f.session == l.sid, auth)
	decision := l.dst.receive(l.src.n, raw)
	c := contextFor(f)
	if _, ok := l.cache[c.key]; ok || len(l.cache) >= 64 || !l.listen {
		return decision, nil
	}
	l.cache[c.key] = cachedSeed{c, l.dst.ms}
	body := readyBody(c.key, raw)
	return decision, append(body, ed25519.Sign(l.dst.key, readyInput(body))...)
}

func (l *readyLane) accept(record []byte) bool {
	if !l.valid(l.src, l.dst.n) || len(record) != 132 {
		return false
	}
	return l.pending[id(record[4:])].accept(record, unhex(l.src.node(l.dst.n).Signing), l.src.ms)
}

func TestEthernetReadyExamples(t *testing.T) {
	var data struct {
		Profile  string
		Examples []struct{ Name, Seed, Peer, Ready string }
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "compact-003", "examples.json"))
	hash := sha256.Sum256(b)
	if err != nil || hx(hash[:]) != "d025db8789ac5445ded3a4b409f61f425473d97ee700514eba1e1ba1fb576b50" ||
		json.Unmarshal(b, &data) != nil || len(data.Examples) != 7 {
		t.Fatal("example file", err)
	}
	for _, v := range data.Examples {
		seed, record, pub := unhex(v.Seed), unhex(v.Ready), unhex(v.Peer)
		f, code := decode(seed, unhex(data.Profile))
		if code != "" {
			t.Fatal(v.Name, code)
		}
		p := pendingSeed{body: readyBody(contextFor(f).key, seed)}
		for i := range record {
			altered := bytes.Clone(record)
			altered[i] ^= 1
			q := p
			if q.accept(altered, pub, 0) {
				t.Fatal(v.Name, i)
			}
		}
		late, exhausted := p, p
		if late.accept(record, pub, 1000) || !p.accept(record, pub, 999) || p.accept(record, pub, 999) {
			t.Fatal(v.Name, "deadline or duplicate")
		}
		for range 4 {
			exhausted.accept(record, make([]byte, 32), 1)
		}
		if exhausted.checks != 3 || exhausted.accept(record, pub, 2) {
			t.Fatal(v.Name, "signature budget")
		}
	}
}

func TestEthernetReadyBoundaries(t *testing.T) {
	a := ready(t)
	a[1].start(8193)
	l := newLane(a[1], a[3], true, true)
	full := func(pos int) []byte { return a[1].take(a[1].emitPart(pos, 1)["ticket"].(uint64)).raw }
	one, two := full(0), full(128)
	wire := l.encode(one, false)
	bad := bytes.Clone(wire)
	bad[len(bad)-1] ^= 1
	rejectLab(t, auth, func() { l.receive(bad) })
	if len(l.cache) != 0 {
		t.Fatal("cache seeded before admission")
	}
	_, record := l.receive(wire)
	other := newLane(a[1], a[3], true, true)
	other.encode(two, false)
	if other.accept(record) || !l.accept(record) || l.accept(record) {
		t.Fatal("wrong seed or duplicate")
	}
	compressed := l.encode(two, false)
	if string(compressed[14:18]) != "IXC1" || !bytes.Equal(l.encode(two, true), two) {
		t.Fatal("full retry")
	}
	k := ruleKey(1, 2)
	p := a[3].view.policies[k]
	p.current.Status = 2
	a[3].view.policies[k] = p
	rejectLab(t, denied, func() { l.receive(compressed) })
	a[1].drop(3)
	if l.accept(record) {
		t.Fatal("dropped session")
	}
	rejectLab(t, unavailable, func() { l.encode(two, false) })
}

// Enumerate all eight support combinations on the three active nodes.
// Each of the four directed links can independently lose its one READY.
func TestEthernetReadyMatrix(t *testing.T) {
	var out *json.Encoder
	if path := os.Getenv("IPVX_READY_TRACE"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				t.Error(err)
			}
		}()
		out = json.NewEncoder(f)
	}
	var histogram [5]int
	cases, proofs, accepted, delivered, frames, encoded, octets := 0, 0, 0, 0, 0, 0, 0
	for _, src := range []int{1, 2} {
		dst := 3 - src
		for _, relay := range []int{3, 4} {
			for mode := range 8 {
				for loss := range 16 {
					a := ready(t)
					if relay == 4 {
						a[src].drop(3)
						a[dst].drop(3)
					}
					path := [5]int{src, relay, dst, relay, src}
					var wires [16]string
					var records [4]string
					var lanes [4]*readyLane
					var expect [4]bool
					support := map[int]bool{src: mode&1 != 0, relay: mode&2 != 0, dst: mode&4 != 0}
					count := 0
					for i := range lanes {
						x, y := path[i], path[i+1]
						lanes[i] = newLane(a[x], a[y], support[x], support[y])
						expect[i] = support[x] && support[y] && loss&(1<<i) == 0 && (i == 0 || expect[i-1])
						if expect[i] {
							count++
						}
					}
					const size = 3*chunk + 1
					a[src].start(size)
					for part := range 4 {
						m := a[src].emitPart(part*chunk, 1)
						force := false
						for i, l := range lanes {
							q := l.src.take(m["ticket"].(uint64))
							wire := l.encode(q.raw, force)
							short := string(wire[14:18]) == "IXC1"
							if q.peer != l.dst.n || short != (part != 0 && expect[i]) {
								t.Fatalf("source %d relay %d support %03b loss %04b part %d lane %d", src, relay, mode, loss, part, i)
							}
							if short {
								encoded++
							}
							frames++
							octets += len(wire)
							force = !short
							step, ack := l.receive(wire)
							if out != nil {
								wires[4*part+i] = hx(wire)
								if part == 0 {
									records[i] = hx(ack)
								}
							}
							if (ack != nil) != (part == 0 && l.listen) {
								t.Fatal("READY count")
							}
							if ack != nil {
								proofs++
								if loss&(1<<i) == 0 {
									ok := l.accept(ack)
									if ok != l.send {
										t.Fatal("wrong readiness decision")
									}
									if ok {
										accepted++
									}
								}
							}
							if i == 1 && step["disposition"] != "NEW" {
								t.Fatal("application delivery")
							}
							if i < 3 {
								m = step["out"].(meta)
							} else if step["disposition"] != "RECEIPT" {
								t.Fatal("receipt")
							}
						}
					}
					a[dst].result()
					if a[src].stream.base != size || len(a[src].view.outbox) != 0 || !bytes.Equal(a[src].stream.data, a[dst].stream.data) {
						t.Fatal("incomplete transfer")
					}
					histogram[count]++
					if out != nil {
						err := out.Encode(meta{
							"source": src, "via": relay, "mode": mode, "loss": loss,
							"keys":  []string{a[src].node(src).Signing, a[src].node(relay).Signing, a[src].node(dst).Signing},
							"ready": records, "frames": wires,
						})
						if err != nil {
							t.Fatal(err)
						}
					}
					cases++
					delivered += size
				}
			}
		}
	}
	t.Logf("cases=%d bytes=%d frames=%d IXC1=%d link_bytes=%d proofs=%d control_bytes=%d activated=%d lanes=%v",
		cases, delivered, frames, encoded, octets, proofs, 132*proofs, accepted, histogram)
	if cases != 512 || delivered != 197120 || frames != 8192 || encoded != 276 ||
		octets != 8936736 || proofs != 1024 || accepted != 256 || histogram != [5]int{448, 48, 8, 4, 4} {
		t.Fatal("matrix accounting")
	}
}
