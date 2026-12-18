//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
)

const chunk = 128
const maxObject = 1000000

type flight struct {
	attempts int
	due      uint64
}

// Keep the original request binding after it leaves the active send window.
// The keys are immutable inside this one-stream, one-peer lab. State lives
// for the transfer, including a cutover to an identical signed registry.
type completedRequest struct {
	request sent
	result  id
}

type stream struct {
	sender               bool
	token                [16]byte
	total                int
	hash                 id
	data                 []byte
	base, window, credit int
	sent                 map[int]flight
	completed            map[id]completedRequest
	acked                map[int]bool
	buffered             map[int][]byte
}

func messageID(data []byte) id { return sha256.Sum256(append([]byte("IPvX/STREAM-001\x00"), data...)) }

func (a *actor) statement(stage byte, value any) meta {
	s := a.stream
	b := append([]byte("IPvX STACK-002 endpoint evidence v1\x00"), stage)
	b = addNode(addID(b, id(unhex(a.view.test.C.Block))), a.n)
	b = append(b, s.token[:]...)
	b = addID(add64(b, uint64(s.total)), s.hash)
	return meta{"value": value, "stream": hx(s.token[:]), "signature": hx(ed25519.Sign(a.key, b))}
}

func (a *actor) start(size int) meta {
	demand(a.n <= 2 && a.stream == nil && size > 0 && size <= maxObject, denied)
	s := &stream{sender: true, total: size, data: make([]byte, size), window: 1, sent: map[int]flight{}, acked: map[int]bool{}}
	rand.Read(s.token[:])
	s.completed = make(map[id]completedRequest)
	demand(!zero(s.token[:]), invalid)
	for i := range s.data {
		s.data[i] = byte(i % 251)
	}
	s.hash = sha256.Sum256(s.data)
	a.stream = s
	return a.statement(1, hx(s.hash[:]))
}
func (a *actor) result() meta {
	s := a.stream
	demand(s != nil && !s.sender && len(s.data) == s.total && sha256.Sum256(s.data) == s.hash, invalid)
	return a.statement(2, meta{"size": s.total, "digest": hx(s.hash[:])})
}
func (s *stream) part(pos int) []byte {
	data := s.data[pos:min(pos+chunk, s.total)]
	b := add16([]byte{'I', 'X', 'T', '1', 2, 0}, len(data))
	b = append(b, s.token[:]...)
	b = add64(add64(b, uint64(pos)), uint64(s.total))
	return append(addID(b, s.hash), data...)
}
func (a *actor) emitPart(pos int, attempts int) meta {
	s := a.stream
	plain := s.part(pos)
	hash := sha256.Sum256(plain)
	msg := messageID(plain)
	if attempts == 1 {
		_, done := s.completed[msg]
		demand(!done, invalid)
		demand(len(a.view.outbox) < 8, denied)
		a.view.outbox = append(a.view.outbox, sent{Source: uint64(a.n), Destination: uint64(3 - a.n),
			Message: hx(msg[:]), Hash: hx(hash[:])})
	}
	s.sent[pos] = flight{attempts, a.ms + (1000 << (attempts - 1))}
	if a.live != nil && a.live.loss != nil && pos >= a.live.cut && pos < a.live.recovered() {
		a.live.recordAttempt(pos, attempts)
	}
	m := a.packet(5, plain, msg, hash)
	if a.live != nil && a.live.ready != nil {
		m["retry"] = attempts > 1
	}
	if a.live != nil && a.live.codec != nil {
		demand(attempts == 1 || attempts == 2, "EXPIRED")
		m["retry"] = attempts == 2
		if pos == a.live.guardOffset() {
			if attempts == 1 {
				a.live.events["guard_send_ms"] = a.ms
			} else {
				a.live.events["guard_retry_ms"] = a.ms
			}
		}
	}
	return m
}

func (a *actor) poll() meta {
	return a.pollUntil(maxObject)
}

func (a *actor) pollUntil(end int) meta {
	s := a.stream
	demand(s != nil && s.sender, denied)
	frames := []meta{}
	if s.base < s.total {
		retry := s.total
		for pos, f := range s.sent {
			if a.ms >= f.due {
				demand(f.attempts < 3, "EXPIRED")
				retry = min(retry, pos)
			}
		}
		if retry < s.total {
			s.window, s.credit = 1, 0
			frames = append(frames, a.emitPart(retry, s.sent[retry].attempts+1))
		} else {
			for i := s.base; i < min(end, s.total, s.base+8*chunk) && len(s.sent) < s.window; i += chunk {
				if _, pending := s.sent[i]; !pending && !s.acked[i] {
					frames = append(frames, a.emitPart(i, 1))
				}
			}
		}
	}
	return meta{"done": s.base == s.total, "frames": frames}
}

func (a *actor) acknowledge(msg id, plain []byte) {
	s := a.stream
	demand(s != nil && s.sender && len(plain) == 162 && plain[96] == 2 && [16]byte(plain[138:]) == s.token, invalid)
	off := u64(plain[154:])
	demand(off < uint64(s.total) && off%chunk == 0, invalid)
	pos := int(off)
	demand(messageID(s.part(pos)) == msg, invalid)
	_, pending := s.sent[pos]
	demand(pending, invalid)
	_, done := s.completed[msg]
	demand(!done && len(s.completed) < (s.total+chunk-1)/chunk, invalid)
	idx := -1
	for i, request := range a.view.outbox {
		if request.Message == hx(msg[:]) {
			idx = i
			break
		}
	}
	demand(idx >= 0, "UNKNOWN")
	s.completed[msg] = completedRequest{a.view.outbox[idx], sha256.Sum256(plain[138:])}
	a.view.outbox = append(a.view.outbox[:idx], a.view.outbox[idx+1:]...)
	delete(s.sent, pos)
	s.acked[pos] = true
	for s.acked[s.base] {
		delete(s.acked, s.base)
		s.base = min(s.total, s.base+chunk)
	}
	s.credit++
	if s.credit >= s.window {
		s.credit = 0
		s.window = min(8, s.window+1)
	}
}

func (a *actor) accept(plain []byte, msg, hash id, peer int) (string, meta) {
	demand(len(plain) > 72 && len(plain) <= 200 && string(plain[:6]) == "IXT1\x02\x00" && u16(plain[6:]) == len(plain)-72 &&
		messageID(plain) == msg, invalid)
	token := [16]byte(plain[8:])
	off, total, checksum := u64(plain[24:]), u64(plain[32:]), id(plain[40:])
	demand(!zero(token[:]) && total <= maxObject && off < total && off%chunk == 0 && uint64(len(plain)-72) == min(uint64(chunk), total-off), invalid)
	if a.stream == nil {
		a.stream = &stream{total: int(total), token: token, hash: checksum, buffered: map[int][]byte{}}
	}
	s := a.stream
	demand(!s.sender && s.total == int(total) && s.token == token && s.hash == checksum, invalid)
	pos := int(off)
	demand(pos < len(s.data)+8*chunk, denied)
	body := plain[72:]
	status := "DUPLICATE"
	if pos < len(s.data) {
		demand(bytes.Equal(body, s.data[pos:pos+len(body)]), "MESSAGE_CONFLICT")
	} else if prev, ok := s.buffered[pos]; ok {
		demand(bytes.Equal(body, prev), "MESSAGE_CONFLICT")
	} else {
		status = "NEW"
		s.buffered[pos] = bytes.Clone(body)
		for s.buffered[len(s.data)] != nil {
			next := s.buffered[len(s.data)]
			delete(s.buffered, len(s.data))
			s.data = append(s.data, next...)
		}
		if len(s.data) == s.total {
			demand(sha256.Sum256(s.data) == s.hash, invalid)
		}
	}
	if status == "DUPLICATE" && a.live != nil {
		a.live.duplicate(peer, pos)
	}
	ack := add64(bytes.Clone(s.token[:]), off)
	b := addID(addID(addNode(nil, 3-a.n), msg), hash)
	b = append(b, 2, 0, 0, 0, 0, 0, 0, 0)
	b = addID(add16(b, len(ack)), sha256.Sum256(ack))
	return status, a.packet(6, append(b, ack...), msg, hash)
}
