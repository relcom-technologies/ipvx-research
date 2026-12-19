// Offline port for node 1. Build with STREAM-002 wire.go, switch.go, object.go and grant.go.
package main

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type fields map[string]json.RawMessage
type reply map[string]any

// The local driver sends one operation per line. Keep exact field names and
// distinguish omitted fields and nulls from legitimate zero offsets or times.
func (m *fields) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return errWire
	}
	out := fields{}
	for d.More() {
		name, err := d.Token()
		key, ok := name.(string)
		var value json.RawMessage
		if err != nil || !ok || out[key] != nil || d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return errWire
		}
		out[key] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return errWire
	}
	*m = out
	return nil
}

func (m fields) get(key string, target any) bool {
	return json.Unmarshal(m[key], target) == nil
}

func (m fields) binary(key string, dst []byte) bool {
	var value string
	if !m.get(key, &value) || len(value) != 2*len(dst) {
		return false
	}
	_, err := hex.Decode(dst, []byte(value))
	return err == nil && hex.EncodeToString(dst) == value
}

type lane struct {
	context               [32]byte
	in, out               Link
	data, ack             cipher.AEAD
	until, sent, received uint64
}

func (l *lane) setup(m fields, peer byte, used map[[32]byte]bool) error {
	var neighbor byte
	if len(m) != 7 || !m.get("peer", &neighbor) || neighbor != peer ||
		!m.get("until", &l.until) || !grantAllowed(0, 0, l.until) {
		return errWire
	}
	l.in = Link{From: peer, To: 1}
	l.out = Link{From: 1, To: peer}
	var data, ack [32]byte
	for name, dst := range map[string]*[32]byte{
		"context": &l.context, "data": &data, "ack": &ack, "read": &l.in.Key, "send": &l.out.Key,
	} {
		if !m.binary(name, dst[:]) || *dst == [32]byte{} || used[*dst] {
			return errWire
		}
		used[*dst] = true
	}
	var err error
	l.data, err = AEAD(data)
	if err != nil {
		return err
	}
	l.ack, err = AEAD(ack)
	return err
}

// Each worker has a single role, hence exactly one frame kind per direction.
func (l *lane) seal(a cipher.AEAD, r Record, body []byte, total uint64) (string, error) {
	r.Context, r.Seq = l.context, l.sent+1
	raw, err := Seal(a, l.out, r, body, total)
	if err != nil {
		return "", err
	}
	l.sent++
	return hex.EncodeToString(raw), nil
}

func (l *lane) open(a cipher.AEAD, kind byte, frame string, total uint64) (Record, []byte, error) {
	raw, err := hex.DecodeString(frame)
	if err != nil || hex.EncodeToString(raw) != frame {
		return Record{}, nil, errWire
	}
	r, err := Check(raw, l.in, l.context, kind, 6, l.received+1, total)
	if err != nil {
		return Record{}, nil, err
	}
	body, err := Open(a, raw)
	if err != nil {
		return Record{}, nil, err
	}
	l.received++
	return r, body, nil
}

// The file port opens exactly one fixed name in the worker's private directory.
// Keep its descriptor and at most 97,657 digests, never the entire object.
type fileSource struct {
	file *os.File
	sums [][sha256.Size]byte
}

func privateDir() bool {
	dir, err := os.Stat(".")
	return err == nil && dir.IsDir() && dir.Mode().Perm()&0077 == 0
}

func (src *fileSource) matches(total uint64) bool {
	current, err := src.file.Stat()
	if err != nil || !current.Mode().IsRegular() || current.Mode().Perm()&0077 != 0 ||
		current.Size() != int64(total) {
		return false
	}
	named, err := os.Lstat("input")
	return err == nil && named.Mode().IsRegular() && os.SameFile(current, named)
}

func (src *fileSource) verify(total uint64, digest [32]byte) error {
	if !src.matches(total) {
		return errWire
	}
	src.sums = make([][sha256.Size]byte, (total+receiveBatch-1)/receiveBatch)
	h := sha256.New()
	buf := make([]byte, receiveBatch)
	for first := uint64(0); first < total; first += receiveBatch {
		part := buf[:min(receiveBatch, total-first)]
		if _, err := src.file.ReadAt(part, int64(first)); err != nil {
			return err
		}
		h.Write(part)
		src.sums[first/receiveBatch] = sha256.Sum256(part)
	}
	if !src.matches(total) || !bytes.Equal(h.Sum(nil), digest[:]) {
		return errWire
	}
	return nil
}

// Recheck the exact bytes that will be sealed, also on the alternate lane.
func (src *fileSource) read(first, total uint64) ([]byte, error) {
	part := make([]byte, min(receiveBatch, total-first))
	if _, err := src.file.ReadAt(part, int64(first)); err != nil {
		return nil, err
	}
	if !src.matches(total) || sha256.Sum256(part) != src.sums[first/receiveBatch] {
		return nil, errWire
	}
	return part, nil
}

// STREAM-015 uses elapsed microseconds from the local start signal.
const (
	renewAt       = 2_500_000
	initialExpiry = 4_000_000
	renewedExpiry = 6_700_000
)

type session struct {
	lanes       [2]lane
	now         uint64
	hardUntil   uint64 // STREAM-017 ceiling on both grants. Zero in earlier modes.
	total       uint64
	digest      [32]byte
	rx          *Receiver
	receive7    bool // STREAM-008, selected only by the command line.
	lingerUntil uint64
	// Sender state. The first unacknowledged offset survives a lane change.
	seed            [16]byte
	input           *fileSource
	renewSend       bool
	active          int
	first, deadline uint64
	waiting, retry  bool
}

func (s *session) batch(first uint64) []byte {
	seed := binary.BigEndian.AppendUint32(s.seed[:], uint32(first))
	return sha3.SumSHAKE256(seed, int(min(receiveBatch, s.total-first)))
}

func (s *session) init(m fields, mode string) error {
	var op string
	var source uint64
	var config []fields
	if !m.get("op", &op) || op != "init" || !m.get("source", &source) ||
		!m.get("total", &s.total) || !m.binary("sha256", s.digest[:]) ||
		!m.get("lanes", &config) || len(config) != 2 {
		return errWire
	}
	window := mode == "window-send" || mode == "window-receive"
	fileFields := 5
	if window {
		if !m.get("hard_until", &s.hardUntil) || s.hardUntil == 0 || s.hardUntil > 190_000_000 {
			return errWire
		}
		fileFields++
	}
	s.receive7 = mode == "receive7" || mode == "auto7" || mode == "file-receive" || mode == "window-receive"
	peers := [2]byte{3, 23}
	s.renewSend = mode == "renew-send"
	if window || mode == "file-send" || mode == "file-receive" || s.renewSend {
		var first byte
		if len(m) != fileFields || s.total == 0 || s.total > objectLimit || !privateDir() || !config[0].get("peer", &first) {
			return errWire
		}
		if first == peers[1] {
			peers[0], peers[1] = peers[1], peers[0]
		}
	} else if s.total != 40_961 && (!s.receive7 || s.total != 43_520) {
		return errWire
	}
	used := make(map[[32]byte]bool)
	for i, peer := range peers {
		if err := s.lanes[i].setup(config[i], peer, used); err != nil {
			return err
		}
		if window && s.lanes[i].until > s.hardUntil {
			return errWire
		}
	}
	if s.renewSend && (s.lanes[0].until != initialExpiry || s.lanes[1].until != initialExpiry) {
		return errWire
	}
	if mode == "file-send" || mode == "window-send" || s.renewSend {
		if source != 1 {
			return errWire
		}
		// Never follow a symlink or block waiting for a FIFO writer.
		f, err := os.OpenFile("input", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		src := &fileSource{file: f}
		if err := src.verify(s.total, s.digest); err != nil {
			f.Close()
			return err
		}
		s.input = src
		return nil
	}
	if mode == "send" || mode == "auto" {
		if source != 1 || len(m) != 6 || !m.binary("seed", s.seed[:]) {
			return errWire
		}
		h := sha256.New()
		for first := uint64(0); first < s.total; first += receiveBatch {
			h.Write(s.batch(first))
		}
		if !bytes.Equal(h.Sum(nil), s.digest[:]) {
			return errWire
		}
		return nil
	}
	if (mode != "receive" && !s.receive7) || source != 2 || len(m) != fileFields {
		return errWire
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	sink, err := NewSink(filepath.Join(dir, "received"), s.total, s.digest)
	if err != nil {
		return err
	}
	s.rx = NewReceiver(sink)
	return nil
}

func (s *session) send(clock func() uint64) (reply, error) {
	l := &s.lanes[s.active]
	if s.first >= s.total || s.waiting || s.now >= l.until {
		return nil, errWire
	}
	// A replacement batch inherits an absolute deadline from the initial
	// attempt. A delay after switching cannot extend it.
	if !s.retry {
		s.deadline = s.now + 1_000_000
		if s.first+receiveBatch >= s.total {
			s.deadline = s.now + 5_000_000
		}
	}
	if s.now >= s.deadline {
		return nil, errWire
	}
	var body []byte
	if s.input != nil {
		var err error
		body, err = s.input.read(s.first, s.total)
		if err != nil {
			return nil, err
		}
		if clock == nil {
			return nil, errWire
		}
		if at := clock(); at < s.now || !senderAllowed(at, s.deadline, l.until) {
			return nil, errWire
		}
	} else {
		body = s.batch(s.first)
	}
	count := uint16((len(body) + Chunk - 1) / Chunk)
	frames := make([]string, 0, count)
	for pos := 0; pos < len(body); pos += Chunk {
		r := Record{Kind: 1, Count: count, First: s.first, Offset: s.first + uint64(pos)}
		frame, err := l.seal(l.data, r, body[pos:min(pos+Chunk, len(body))], s.total)
		if err != nil {
			return nil, err
		}
		frames = append(frames, frame)
	}
	s.waiting = true
	return reply{"lane": s.active, "frames": frames}, nil
}

func (s *session) ack(m fields) (reply, error) {
	var id int
	var frame string
	l := &s.lanes[s.active]
	if !s.waiting || s.now >= s.deadline || !m.get("lane", &id) || id != s.active ||
		s.now >= l.until || !m.get("frame", &frame) {
		return nil, errWire
	}
	r, body, err := l.open(l.ack, 2, frame, s.total)
	end := min(s.first+receiveBatch, s.total)
	if err != nil || r.First != s.first || r.Offset != end || uint64(r.Count) != (end-s.first+Chunk-1)/Chunk ||
		(end == s.total && !bytes.Equal(body, s.digest[:])) {
		return nil, errWire
	}
	s.first, s.waiting, s.retry = end, false, false
	return reply{"end": end, "digest": hex.EncodeToString(body)}, nil
}

// STREAM-016 treats expiry as a distinct terminal outcome only for the
// repeated final batch. A first send on lane 1 after an earlier switch
// still follows the original sender rules.
var errUnconfirmed = errors.New("final retry unconfirmed")

func (s *session) finalRetry() bool {
	return s.renewSend && s.active == 1 && s.waiting && s.retry && s.first+receiveBatch >= s.total
}

// Authentication and the digest check can consume the rest of the window.
// Stage the ACK on a sender copy so even the lane sequence stays unchanged
// until both bounds have been checked again at the actual acceptance time.
func (s *session) autoAck(m fields, origin time.Time) (reply, error) {
	pending := *s
	result, err := pending.ack(m)
	if err != nil {
		return nil, err
	}
	at := uint64(time.Since(origin).Microseconds())
	if at < s.now {
		return nil, errWire
	}
	if !senderAllowed(at, s.deadline, s.lanes[s.active].until) {
		if s.finalRetry() {
			s.now = at
			return nil, errUnconfirmed
		}
		return nil, errWire
	}
	pending.now = at
	*s = pending
	result["op"], result["at"] = "accepted", at
	return result, nil
}

func (s *session) timeout() (reply, error) {
	if !s.waiting || s.active != 0 || s.now < s.deadline || s.now >= s.lanes[1].until {
		return nil, errWire
	}
	if s.first+receiveBatch >= s.total {
		s.deadline += 2_000_000
	} else {
		s.deadline += 1_000_000
	}
	if s.now >= s.deadline {
		return nil, errWire
	}
	s.active, s.waiting, s.retry = 1, false, true
	return reply{"lane": 1}, nil
}

func (s *session) live(id int, at uint64) bool {
	return at < s.lanes[id].until && (s.lingerUntil == 0 || at < s.lingerUntil)
}

// Logical commands evaluate the whole batch at s.now. In auto7 each
// command carries one frame and authentication may consume the remaining time.
func (s *session) receive(m fields, clock func() uint64) (reply, error) {
	var id int
	var frames []string
	if !m.get("lane", &id) || id < 0 || id >= len(s.lanes) || !m.get("frames", &frames) ||
		len(frames) < 1 || len(frames) > 8 || (clock != nil && len(frames) != 1) || !s.live(id, s.now) {
		return nil, errWire
	}
	l := &s.lanes[id]
	rx := s.rx
	matches := 0
	ack := ""
	for i, frame := range frames {
		r, body, err := l.open(l.data, 1, frame, s.total)
		if err != nil {
			return nil, err
		}
		if clock != nil && !s.live(id, clock()) {
			return nil, errWire
		}
		ready, duplicate, err := rx.Accept(id, r, body)
		if err != nil || (ready && i != len(frames)-1) {
			return nil, errWire
		}
		if duplicate {
			matches++
		}
		if !ready {
			continue
		}
		var payload []byte
		if rx.cursor == s.total {
			sum, err := rx.sink.Finish()
			if err != nil {
				return nil, err
			}
			payload = sum[:]
		}
		response := Record{Kind: 2, First: r.First, Count: r.Count, Offset: rx.cursor}
		ack, err = l.seal(l.ack, response, payload, s.total)
		if err != nil {
			return nil, err
		}
		if clock == nil && id == 0 && rx.cursor == s.total {
			s.lingerUntil = s.now + 6_000_000
			if s.receive7 {
				s.lingerUntil = s.now + 7_000_000
			}
		}
	}
	return reply{"p": rx.cursor, "f": rx.sink.Next(), "matches": matches, "ack": ack}, nil
}

func (s *session) grant(m fields) (int, uint64, error) {
	if s.renewSend { // Only waitRenewal may accept the requested extension.
		return 0, 0, errWire
	}
	var id int
	var until uint64
	if !m.get("lane", &id) || id < 0 || id >= len(s.lanes) || !m.get("until", &until) ||
		(s.hardUntil != 0 && until > s.hardUntil) || !grantAllowed(s.lanes[id].until, s.now, until) {
		return 0, 0, errWire
	}
	s.lanes[id].until = until
	return id, until, nil
}

func (s *session) step(m fields) (reply, error) {
	var op string
	var now uint64
	if !m.get("op", &op) || !m.get("now", &now) || now < s.now {
		return nil, errWire
	}
	s.now = now
	// Each command is atomic at now. Test the old grant before an extension.
	// After closure only finish is legal, and it still requires a full batch.
	if s.receive7 && s.rx.sink.sealed {
		alternateDone := s.rx.lane == 1 && s.rx.cursor == s.total
		closed := alternateDone || now >= min(s.lingerUntil, s.lanes[1].until)
		if (op == "finish") != closed {
			return nil, errWire
		}
	}
	switch {
	case op == "grant" && len(m) == 4:
		if _, _, err := s.grant(m); err != nil {
			return nil, errWire
		}
		return reply{"granted": true}, nil
	case op == "finish" && len(m) == 2:
		if s.rx != nil {
			if !s.rx.sink.sealed || s.rx.cursor != s.total || s.rx.sink.Close() != nil {
				return nil, errWire
			}
		} else if s.first != s.total || s.waiting {
			return nil, errWire
		}
		return reply{"done": true}, nil
	case s.rx != nil && op == "data" && len(m) == 4:
		return s.receive(m, nil)
	case s.rx == nil && op == "send" && len(m) == 2:
		// In the synchronous file mode, reading and sealing use the command's logical time.
		return s.send(func() uint64 { return now })
	case s.rx == nil && op == "ack" && len(m) == 4:
		return s.ack(m)
	case s.rx == nil && op == "timeout" && len(m) == 2:
		return s.timeout()
	default:
		return nil, errWire
	}
}

// A nil command ends the session on EOF, an oversized line or invalid JSON.
func readCommand(in *bufio.Reader) fields {
	line, err := in.ReadSlice('\n')
	var m fields
	if err != nil || json.Unmarshal(line, &m) != nil {
		return nil
	}
	return m
}

// waitRenewal runs only while the original final ACK is outstanding.
// It returns true on a terminal expiry. A grant resumes the ordinary wait
// with the original ACK deadline. An ACK completes the batch as usual.
func (s *session) waitRenewal(origin time.Time, commands <-chan fields, w io.Writer) (bool, error) {
	out := json.NewEncoder(w)
	clock := func() uint64 { return uint64(time.Since(origin).Microseconds()) }
	expired := func() (bool, error) {
		s.now = clock()
		return true, out.Encode(reply{"op": "expired", "lane": 1, "at": s.now})
	}
	requested := false
	for {
		wake := renewAt
		if requested {
			wake = initialExpiry
		}
		timer := time.NewTimer(time.Until(origin.Add(time.Duration(wake) * time.Microsecond)))
		var m fields
		var tick bool
		select {
		case <-timer.C:
			// A queued grant cannot answer a request we have not sent.
			// Process a simultaneous primary ACK before asking to renew.
			select {
			case m = <-commands:
			default:
				tick = true
			}
		case m = <-commands:
			timer.Stop()
		}
		// Expiry wins even when a command was ready on the same wakeup.
		s.now = clock()
		if s.now >= initialExpiry {
			return expired()
		}
		if tick {
			if requested || s.now < renewAt {
				continue
			}
			line, err := json.Marshal(reply{"op": "renew", "lane": 1, "at": s.now, "until": renewedExpiry})
			if err != nil {
				return false, err
			}
			line = append(line, '\n')
			if clock() >= initialExpiry {
				return expired()
			}
			if n, err := w.Write(line); err != nil || n != len(line) {
				return false, errWire
			}
			requested = true
			continue
		}
		var op string
		if len(m) != 3 || !m.get("op", &op) {
			return false, errWire
		}
		if op == "ack" {
			result, err := s.autoAck(m, origin)
			if err != nil {
				return false, err
			}
			return false, out.Encode(result)
		}
		var id int
		var until uint64
		if !requested || op != "grant" || !m.get("lane", &id) || id != 1 ||
			!m.get("until", &until) || until != renewedExpiry {
			return false, errWire
		}
		s.now = clock()
		if s.now >= initialExpiry {
			return expired()
		}
		if !grantAllowed(s.lanes[id].until, s.now, until) {
			return false, errWire
		}
		s.lanes[id].until = until
		return false, out.Encode(reply{"op": "granted", "lane": id, "until": until, "at": s.now})
	}
}

// Keep one absolute timer per attempt, including the time spent writing the
// batch. A grant changes just the lane expiry, never the ACK deadline.
func (s *session) wait(origin time.Time, commands <-chan fields, out *json.Encoder) error {
	cutoff := s.deadline
	finalRetry := s.finalRetry()
	if finalRetry {
		cutoff = min(cutoff, s.lanes[1].until)
	}
	timer := time.NewTimer(time.Until(origin.Add(time.Duration(cutoff) * time.Microsecond)))
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			s.now = uint64(time.Since(origin).Microseconds())
			if finalRetry {
				return errUnconfirmed
			}
			_, err := s.timeout()
			return err
		case m := <-commands:
			// A line and the timer can both be ready after a delay.
			s.now = uint64(time.Since(origin).Microseconds())
			if finalRetry && s.now >= cutoff {
				return errUnconfirmed
			}
			var op string
			if s.now >= s.deadline || len(m) != 3 || !m.get("op", &op) {
				return errWire
			}
			switch op {
			case "grant":
				id, until, err := s.grant(m)
				if err != nil || id < s.active {
					return errWire
				}
				if err := out.Encode(reply{"op": "granted", "lane": id, "until": until, "at": s.now}); err != nil {
					return err
				}
			case "ack":
				result, err := s.autoAck(m, origin)
				if err != nil {
					return err
				}
				return out.Encode(result)
			default:
				return errWire
			}
		}
	}
}

func (s *session) receiveDeadline() uint64 {
	if s.lingerUntil == 0 {
		return max(s.lanes[0].until, s.lanes[1].until)
	}
	return min(s.lingerUntil, s.lanes[1].until)
}

func (s *session) closeReceiver(out *json.Encoder, at uint64, reason string) error {
	partial := s.rx.cursor != s.total
	if !s.rx.sink.sealed || s.rx.sink.Close() != nil {
		return errWire
	}
	if err := out.Encode(reply{"op": "closed", "at": at, "reason": reason, "partial": partial}); err != nil {
		return err
	}
	if partial {
		return errWire
	}
	return out.Encode(reply{"done": true})
}

// The deadline takes precedence even when a command was ready at wakeup.
// The bool indicates a successful local close. Any error is terminal.
func (s *session) receiveEvent(m fields, clock func() uint64, w io.Writer) (bool, error) {
	out := json.NewEncoder(w)
	s.now = clock()
	if s.now >= s.receiveDeadline() {
		reason := "grant"
		if s.lingerUntil <= s.lanes[1].until {
			reason = "limit"
		}
		return true, s.closeReceiver(out, s.now, reason)
	}
	var op string
	var id int
	if len(m) != 3 || !m.get("op", &op) || !m.get("lane", &id) {
		return false, errWire
	}
	if op == "grant" && id == 1 {
		var until uint64
		if !m.get("until", &until) {
			return false, errWire
		}
		at := clock()
		if !s.live(id, at) || !grantAllowed(s.lanes[id].until, at, until) {
			return false, errWire
		}
		s.lanes[id].until = until
		return false, out.Encode(reply{"op": "granted", "at": at, "lane": id, "until": until})
	}
	if op != "data" {
		return false, errWire
	}
	result, err := s.receive(m, clock)
	if err != nil {
		return false, err
	}
	result["op"], result["lane"], result["at"] = op, id, clock()
	line, err := json.Marshal(result)
	if err != nil {
		return false, err
	}
	line = append(line, '\n')
	// Check after preparing both the authenticated ACK and the JSON reply.
	// The local driver continuously drains this dedicated output pipe.
	if !s.live(id, clock()) {
		return false, errWire
	}
	if n, err := w.Write(line); err != nil || n != len(line) {
		return false, errWire
	}
	if s.rx.cursor != s.total {
		return false, nil
	}
	at := clock()
	if id == 1 {
		return true, s.closeReceiver(out, at, "retry")
	}
	// Only successful submission on the primary arms this fixed window.
	s.lingerUntil = at + 7_000_000
	return false, out.Encode(reply{"op": "sealed", "at": at, "limit": s.lingerUntil})
}

func (s *session) autoReceive(origin time.Time, commands <-chan fields, w io.Writer) error {
	clock := func() uint64 { return uint64(time.Since(origin).Microseconds()) }
	for {
		deadline := origin.Add(time.Duration(s.receiveDeadline()) * time.Microsecond)
		timer := time.NewTimer(time.Until(deadline))
		var m fields
		select {
		case <-timer.C:
		case m = <-commands:
			timer.Stop()
		}
		done, err := s.receiveEvent(m, clock, w)
		if done || err != nil {
			return err
		}
	}
}

// Start the timer before reading the batch. A retry inherits the deadline
// from the first attempt. Only commit the send after submitting all frames.
func (s *session) submitBatch(w io.Writer, clock func() uint64) error {
	pending := *s
	pending.now = clock()
	if pending.now < s.now {
		return errWire
	}
	result, err := pending.send(clock)
	if err != nil {
		return err
	}
	result["op"], result["first"] = "batch", pending.first
	result["at"], result["deadline"] = pending.now, pending.deadline
	line, err := json.Marshal(result)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if pending.input != nil {
		at := clock()
		if at < pending.now || !senderAllowed(at, pending.deadline, pending.lanes[pending.active].until) {
			return errWire
		}
	}
	if n, err := w.Write(line); err != nil || n != len(line) {
		return errWire
	}
	*s = pending
	return nil
}

func (s *session) auto(in *bufio.Reader, w io.Writer) error {
	start := readCommand(in)
	var op string
	if len(start) != 1 || !start.get("op", &op) || op != "start" {
		return errWire
	}
	origin := time.Now()
	// Read one bounded command at a time. Idle stdin or an incomplete line
	// must never hold up a timeout. Only the main goroutine touches s.
	commands := make(chan fields)
	go func() {
		defer close(commands)
		for m := readCommand(in); m != nil; m = readCommand(in) {
			commands <- m
		}
	}()
	if s.rx != nil {
		return s.autoReceive(origin, commands, w)
	}
	out := json.NewEncoder(w)
	clock := func() uint64 { return uint64(time.Since(origin).Microseconds()) }
	for s.first < s.total {
		if err := s.submitBatch(w, clock); err != nil {
			return err
		}
		if s.renewSend && s.active == 0 && s.first+receiveBatch >= s.total {
			expired, err := s.waitRenewal(origin, commands, w)
			if expired || err != nil {
				return err
			}
			if !s.waiting {
				continue
			}
		}
		if err := s.wait(origin, commands, out); err != nil {
			if err == errUnconfirmed {
				return out.Encode(reply{"op": "unconfirmed", "lane": 1, "at": s.now, "first": s.first})
			}
			return err
		}
	}
	return out.Encode(reply{"done": true})
}

func run() error {
	if len(os.Args) != 2 {
		return errWire
	}
	in := bufio.NewReaderSize(os.Stdin, 65536)
	out := json.NewEncoder(os.Stdout)
	var s session
	mode := os.Args[1]
	if err := s.init(readCommand(in), mode); err != nil {
		return err
	}
	if s.rx != nil {
		defer s.rx.sink.Close()
	}
	if s.input != nil {
		defer s.input.file.Close()
	}
	if err := out.Encode(reply{"ready": true}); err != nil {
		return err
	}
	if mode == "auto" || mode == "auto7" || mode == "file-send" || mode == "file-receive" || s.renewSend {
		return s.auto(in, os.Stdout)
	}
	for {
		m := readCommand(in)
		if m == nil {
			return errWire
		}
		result, err := s.step(m)
		if err != nil {
			return err
		}
		if err := out.Encode(result); err != nil || result["done"] == true {
			return err
		}
	}
}

func main() {
	if run() != nil {
		fmt.Println(`{"error":"STOP"}`)
		os.Exit(1)
	}
}
