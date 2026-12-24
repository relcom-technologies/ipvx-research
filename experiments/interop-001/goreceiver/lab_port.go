//go:build stacklab

// COMPACT-002 uses dedicated experimental links for at most 60 seconds.
// A missed context cannot seed the decoder or advance admission state.
package main

import "bytes"

type portKey struct {
	peer int
	tag  id
}

type compactPort struct {
	enabled, full    bool
	evict            byte
	after, sent, got int
	evicted          portKey
	tx, rx           map[portKey]compactContext
}

func (l *liveLoop) enableCodec(mode string) {
	demand(l.loss != nil && l.codec == nil && l.head.Height == 1 && l.ms == 0, invalid)
	p := &compactPort{enabled: mode != "plain"}
	switch mode {
	case "plain", "compact":
	case "data":
		p.evict = 5
	case "receipt":
		p.evict = 6
	default:
		panic(labFailure(invalid))
	}
	p.reset()
	l.codec = p
}

func (l *liveLoop) guardOffset() int { return l.recovered() + 16*chunk }

func (p *compactPort) reset() {
	p.tx, p.rx = map[portKey]compactContext{}, map[portKey]compactContext{}
	p.evicted, p.after, p.full = portKey{}, 0, false
}

func (p *compactPort) forget(peer int) {
	for _, cache := range []map[portKey]compactContext{p.tx, p.rx} {
		for key := range cache {
			if key.peer == peer {
				delete(cache, key)
			}
		}
	}
}

func (p *compactPort) encode(peer int, raw, profile []byte, force bool) []byte {
	f, code := decode(raw, profile)
	success(code)
	next := contextFor(f)
	key := portKey{peer, next.key}
	c, ok := p.tx[key]
	if ok && !force {
		p.sent++
		return append(bytes.Clone(raw[:14]), c.pack(f)...)
	}
	demand(ok || len(p.tx) < 64, denied)
	p.tx[key] = next
	return raw
}

func (l *liveLoop) expand(peer int, raw []byte) []byte {
	p := l.codec
	demand(len(raw) >= 18 && len(raw) <= 1514, malformed)
	p.full = string(raw[14:18]) != "IXC1"
	if p.full {
		return raw
	}
	demand(p.enabled && len(raw) >= 346, malformed)
	p.got++
	key := portKey{peer, id(raw[18:])}
	c, ok := p.rx[key]
	if !ok {
		// In this bounded fixture any unplanned miss ends the test.
		demand(l.n == 4 && key == p.evicted && l.events["miss_us"] == nil, unavailable)
		l.events["miss_us"] = l.elapsed()
		return nil
	}
	return append(bytes.Clone(raw[:14]), c.expand(raw[14:])...)
}

func (l *liveLoop) admitted(peer int, f *frame) {
	p := l.codec
	c := contextFor(f)
	key := portKey{peer, c.key}
	if p.full {
		_, exists := p.rx[key]
		demand(exists || len(p.rx) < 64, denied)
		p.rx[key] = c
		if p.evicted == key {
			demand(l.events["miss_us"] != nil, unavailable)
			l.events["restored_us"] = l.elapsed()
			p.evicted = portKey{}
		}
	}
	if l.n == 4 && l.head.Height == 2 && f.kind == p.evict {
		p.after++
		if p.after == 16 {
			p.evicted = key
			delete(p.rx, key)
			l.events["evicted_us"] = l.elapsed()
		}
	}
}
