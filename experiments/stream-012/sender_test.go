// Test autonomous ACK admission on a virtual monotonic clock. No wall
// time is needed to move the authentication step across either bound.
package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

type timedOpen struct {
	cipher.AEAD
	calls int
}

func (a *timedOpen) Open(dst, nonce, ciphertext, additional []byte) ([]byte, error) {
	a.calls++
	plain, err := a.AEAD.Open(dst, nonce, ciphertext, additional)
	time.Sleep(2 * time.Microsecond)
	return plain, err
}

func pendingAck(t *testing.T, final, retry, wrongDigest bool) (*session, *timedOpen, fields) {
	t.Helper()
	s := &session{total: 40_961, digest: sha256.Sum256([]byte("test digest")), waiting: true, retry: retry}
	if retry {
		s.active = 1
	}
	initial, recovery := ackDeadlines(100, final)
	s.deadline = initial
	if retry {
		s.deadline = recovery
	}
	l := &s.lanes[s.active]
	l.context = [32]byte{1}
	l.in = Link{From: 3, To: 1, Key: [32]byte{2}}
	a, err := AEAD([32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	check := &timedOpen{AEAD: a}
	l.ack = check
	l.until = s.deadline + 100
	var body []byte
	if final {
		s.first = 40_960
		body = bytes.Clone(s.digest[:])
		if wrongDigest {
			body[0] ^= 1
		}
	}
	end := min(s.total, s.first+receiveBatch)
	r := Record{Kind: 2, First: s.first, Offset: end, Context: l.context,
		Count: uint16((end - s.first + Chunk - 1) / Chunk), Hop: 6, Seq: 1}
	raw, err := Seal(a, l.in, r, body, s.total)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(reply{"op": "ack", "lane": s.active, "frame": hex.EncodeToString(raw)})
	var m fields
	if err != nil || json.Unmarshal(input, &m) != nil {
		t.Fatal("bad ACK command")
	}
	return s, check, m
}

func TestAutoSenderCrossing(t *testing.T) {
	for _, final := range []bool{false, true} {
		for _, retry := range []bool{false, true} {
			for _, grantFirst := range []bool{false, true} {
				for _, delta := range []int64{-1, 0, 1} {
					name := fmt.Sprintf("final%t/retry%t/grantFirst%t/offset%d", final, retry, grantFirst, delta)
					t.Run(name, func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							s, auth, m := pendingAck(t, final, retry, false)
							l := &s.lanes[s.active]
							if grantFirst {
								l.until = s.deadline - 100
							}
							end := min(s.total, s.first+receiveBatch)
							checked := int64(min(l.until, s.deadline)) + delta
							s.now = uint64(checked - 2)
							before := *s
							origin := time.Now().Add(-time.Duration(s.now) * time.Microsecond)
							input := make(chan fields, 1)
							input <- m
							var out bytes.Buffer
							err := s.wait(origin, input, json.NewEncoder(&out))
							if auth.calls != 1 || time.Since(origin).Microseconds() != checked {
								t.Fatal("expected one authentication spanning two microseconds")
							}
							if delta >= 0 {
								if err == nil || out.Len() != 0 || *s != before {
									t.Fatal("late ACK affected sender", out.String(), err)
								}
								return
							}
							var got struct {
								Op  string
								At  int64
								End uint64
							}
							if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got.Op != "accepted" ||
								got.At != checked || got.End != end || s.now != uint64(checked) || s.first != end ||
								s.waiting || s.retry || l.received != 1 || s.deadline != before.deadline {
								t.Fatal("missing post-validation acceptance", out.String(), err)
							}
						})
					})
				}
			}
		}
	}
}

func TestAutoSenderPrecheckAndDigest(t *testing.T) {
	for _, reason := range []string{"deadline", "grant", "digest"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, auth, m := pendingAck(t, true, true, reason == "digest")
				s.now = s.deadline - 100
				if reason == "deadline" {
					s.now = s.deadline
				}
				if reason == "grant" {
					s.lanes[s.active].until = s.now
				}
				before := *s
				origin := time.Now().Add(-time.Duration(s.now) * time.Microsecond)
				result, err := s.autoAck(m, origin)
				if err == nil || result != nil || *s != before ||
					(reason == "digest") != (auth.calls == 1) {
					t.Fatal("invalid acknowledgement admitted or wrong validation order")
				}
			})
		})
	}
}
