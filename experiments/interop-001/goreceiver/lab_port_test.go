//go:build stacklab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestEthernetCompactLinks(t *testing.T) {
	reviewMatrix(t, "COMPACT-002", "IPVX_COMPACT_CAPTURES")
}

func extraTraffic(t *testing.T, r liveReport) int {
	t.Helper()
	extra, ok := map[string]int{"plain": 0, "compact": 0, "data": 1, "receipt": 3}[r.Codec]
	if !ok || r.Early {
		t.Fatal("unknown compact experiment")
	}
	return extra
}

// Tap caches deliberately outlive a simulated cache eviction at S. They
// let the reviewer authenticate even the attempted, unforwarded input.
// The caller authenticates all expanded frames with livePhase.
func expandCapture(t *testing.T, r liveReport, profile []byte, data []observation, split int) {
	restoreCapture(t, r, profile, data, split, nil)
}

func restoreCapture(t *testing.T, r liveReport, profile []byte, data []observation, split int,
	observe func(int, lane, id, []byte, bool)) {
	t.Helper()
	type key struct {
		addr [12]byte
		tag  id
	}
	cache := map[key]compactContext{}
	index := map[lane]int{}
	src, dst := int(r.Source), 3-int(r.Source)
	legs := []lane{{src, 4}, {4, dst}, {dst, 4}, {4, src}}
	if observe == nil && r.ReadyOctets != 0 {
		t.Fatal("unexpected control traffic")
	}
	extra := 0
	if observe == nil {
		extra = extraTraffic(t, r)
	}
	digest := sha256.New()
	digest.Write(unhex("d4c3b2a1020004000000000000000000ffff000001000000"))
	encoded, octets := 0, 0
	le := binary.LittleEndian
	for i, o := range data {
		if i == split {
			clear(cache)
			clear(index)
		}
		raw := o.raw
		octets += len(raw)
		addr := [12]byte(raw)
		short := string(raw[14:18]) == "IXC1"
		if short {
			if len(raw) < 346 {
				t.Fatal("short IXC1")
			}
			c, ok := cache[key{addr, id(raw[18:])}]
			if !ok {
				t.Fatal("missing port context")
			}
			raw = append(bytes.Clone(raw[:14]), c.expand(raw[14:])...)
			encoded++
		}
		f, code := decode(raw, profile)
		if code != "" {
			t.Fatal("invalid expanded frame", code)
		}
		if f.kind >= 5 {
			link := lane{int(raw[11]), int(raw[5])}
			index[link]++
			full := r.Codec == "plain" || index[link] == 1 || i < split && (link[0] == 4 || link[1] == 4)
			if i >= split && extra > 0 {
				replacement := 17
				for _, affected := range legs[:extra] {
					if affected == link {
						replacement++
					}
				}
				full = full || index[link] == replacement
			}
			if observe == nil && short == full {
				t.Fatal("encoding schedule", i)
			}
			c := contextFor(f)
			if observe != nil {
				observe(i, link, c.key, raw, short)
			}
			if short && !bytes.Equal(c.pack(f), o.raw[14:]) {
				t.Fatal("not lossless")
			}
			cache[key{addr, c.key}] = c
			if len(cache) > 64 {
				t.Fatal("tap context capacity")
			}
		} else if short {
			t.Fatal("compressed control")
		}
		header := le.AppendUint32(nil, uint32(o.us/1000000))
		header = le.AppendUint32(header, uint32(o.us%1000000))
		header = le.AppendUint32(le.AppendUint32(header, uint32(len(raw))), uint32(len(raw)))
		digest.Write(header)
		digest.Write(raw)
		data[i].raw = raw
	}
	if hx(digest.Sum(nil)) != r.Expanded || encoded != r.Encoded || octets+r.ReadyOctets != r.Octets {
		t.Fatal("capture accounting")
	}
}

func TestEthernetPortMiss(t *testing.T) {
	peers := ready(t)
	s := peers[1]
	s.drop(3)
	s.start(8193)
	relay := peers[4]
	l := activate(relay, 8193, func() int64 { return 100 }, func(queued) { t.Fatal("egress") }, func(meta) {})
	l.enableWindowLoss()
	l.enableCodec("compact")
	makeData := func(pos int) []byte {
		q := s.take(s.emitPart(pos, 1)["ticket"].(uint64))
		if q.peer != 4 {
			t.Fatal("unexpected route")
		}
		return q.raw
	}
	first, second := makeData(0), makeData(128)
	f, _ := decode(first, relay.view.profile)
	l.codec.full = true
	if _, code := relay.view.receive(first); code != "" {
		t.Fatal(code)
	}
	l.admitted(1, f)
	key := portKey{1, contextFor(f).key}
	ctx := l.codec.rx[key]
	next, _ := decode(second, relay.view.profile)
	short := append(bytes.Clone(second[:14]), ctx.pack(next)...)
	rejectLab(t, unavailable, func() { l.expand(2, short) })
	if !bytes.Equal(l.expand(1, short), second) {
		t.Fatal("changed frame")
	}
	floor := relay.view.floors[f.session]
	l.codec.evicted = key
	l.codec.forget(1)
	if l.traffic(1, short) || len(l.codec.rx) != 0 || relay.view.floors[f.session] != floor || l.events["miss_us"] == nil {
		t.Fatal("miss changed admission state")
	}
	bad := bytes.Clone(second)
	bad[len(bad)-1] ^= 1
	rejectLab(t, auth, func() { l.traffic(1, bad) })
	if len(l.codec.rx) != 0 || relay.view.floors[f.session] != floor {
		t.Fatal("failed admission seeded context")
	}
	if _, code := relay.view.receive(second); code != "" {
		t.Fatal(code)
	}
	l.admitted(1, next)
	if l.events["restored_us"] == nil || !bytes.Equal(l.expand(1, short), second) {
		t.Fatal("restoration")
	}
	rejectLab(t, "SESSION_REPLAY", func() { l.traffic(1, short) })
	l.codec.reset()
	rejectLab(t, unavailable, func() { l.expand(1, short) })
}
