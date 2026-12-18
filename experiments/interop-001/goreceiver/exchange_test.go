//go:build exchange

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// Test-only construction from the local public fixture, with no fields
// taken from an expected answer or a pre-existing encrypted packet.
type lab struct {
	t     *testing.T
	nodes map[int]*state
	keys  map[id]ed25519.PrivateKey
}

func (l lab) wrap(first []byte, from, to int, index byte) []byte {
	l.t.Helper()
	s := l.nodes[from]
	a, b := s.local, l.nodes[to].local
	mac := unhex(s.nodes[b].original.MAC)
	raw := append(mac, unhex(s.nodes[a].original.MAC)...)
	raw = append(raw, 0x88, 0xb5)
	raw = append(raw, first...)
	for key, session := range s.sessions {
		t := unhex(session.Transcript)
		x, y := id(t), id(t[32:])
		if !(x == a && y == b || x == b && y == a) {
			continue
		}
		h := binary.BigEndian.AppendUint64(bytes.Clone(key[:]), 1)
		h = append(h, index, 0, 0, 0, 0, 0, 0, 0)
		hash := sha256.Sum256(first[44:])
		h = append(h, hash[:]...)
		h = append(h, a[:]...)
		h = append(h, b[:]...)
		sig := ed25519.Sign(l.keys[a], input("hop", first[:44], h))
		raw = append(raw, h...)
		return append(raw, sig...)
	}
	l.t.Fatal("no session")
	return nil
}

func (l lab) originate(source int, plain []byte, msg, hash id) []byte {
	l.t.Helper()
	s := l.nodes[source]
	a, b := s.local, l.nodes[3-source].local
	src, dst := s.nodes[a].original, s.nodes[b].original
	kind := byte(source + 4)
	prefix := s.test.C.bytes()
	prefix = append(prefix, unhex(src.Owner)...)
	prefix = append(prefix, a[:]...)
	prefix = append(prefix, unhex(dst.Owner)...)
	prefix = append(prefix, b[:]...)
	var policy connection
	for _, p := range s.policies {
		if nft(p.original.From) == a && nft(p.original.To) == b {
			policy = p.original
			break
		}
	}
	prefix = append(prefix, unhex(policy.ID)...)
	for _, n := range []uint64{policy.Version, src.Epoch, dst.Epoch} {
		prefix = binary.BigEndian.AppendUint64(prefix, n)
	}
	prefix = append(prefix, msg[:]...)
	var packet id
	rand.Read(packet[:])
	prefix = append(prefix, packet[:]...)
	prefix = append(prefix, hash[:]...)
	prefix = binary.BigEndian.AppendUint64(prefix, s.test.Now)
	prefix = binary.BigEndian.AppendUint64(prefix, s.test.Now+60)
	prefix = append(prefix, 2, kind-5, 3, 0)
	prefix = binary.BigEndian.AppendUint16(prefix, uint16(len(plain)+16))
	prefix = append(prefix, 0, 0)
	path := []id{a, nft(3), b}
	for _, key := range path {
		prefix = append(prefix, key[:]...)
	}
	for i := range 2 {
		for _, e := range s.edges {
			if s.allowed(e, path[i], path[i+1]) {
				prefix = append(prefix, unhex(e.original.ID)...)
				prefix = binary.BigEndian.AppendUint64(prefix, e.original.Version)
				break
			}
		}
	}
	if len(prefix) != 536 {
		l.t.Fatal("path unavailable")
	}
	header := append([]byte("BCP0"), 0, 2, kind, 0)
	header = binary.BigEndian.AppendUint16(header, uint16(932+len(plain)))
	header = append(header, 0, 0)
	header = append(header, s.profile...)
	pub, err := ecdh.X25519().NewPublicKey(unhex(dst.Encryption))
	if err != nil {
		l.t.Fatal(err)
	}
	key, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		l.t.Fatal(err)
	}
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), input("hpke-info", header, prefix), plain)
	if err != nil {
		l.t.Fatal(err)
	}
	digest := sha256.Sum256(sealed[32:])
	body := append(prefix, sealed[:32]...)
	body = append(body, digest[:]...)
	body = append(body, sealed[32:]...)
	sig := ed25519.Sign(l.keys[a], input("packet", header, body))
	body = append(body, sig...)
	return l.wrap(append(header, body...), source, 3, 0)
}

func (l lab) run(sender, router string, n int) trace {
	t := l.t
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "exchange.py", sender, router, strconv.Itoa(n))
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 4096)
	call := func(v []byte) []byte {
		t.Helper()
		if v != nil {
			if _, err := fmt.Fprintf(stdin, "%x\n", v); err != nil {
				t.Fatal(err)
			}
		}
		if !scanner.Scan() {
			t.Fatal("missing peer reply", sender, router, n, scanner.Err())
		}
		reply, err := hex.DecodeString(scanner.Text())
		if err != nil || len(reply) > 1514 {
			t.Fatal("bad peer reply")
		}
		return reply
	}
	relay := func(raw []byte, dst int) []byte {
		if router == "python" {
			return call(raw)
		}
		check(t, l.nodes[3], raw, "FORWARD", "")
		return l.wrap(raw[14:len(raw)-208], 3, dst, 1)
	}
	var msg, hash id
	var a, c []byte
	if sender == "python" {
		a = call(nil)
	} else {
		plain := make([]byte, n)
		rand.Read(plain)
		rand.Read(msg[:])
		hash = sha256.Sum256(plain)
		remember(l.nodes[1], msg, hash)
		a = l.originate(1, plain, msg, hash)
	}
	b := relay(a, 2)
	if sender == "go" {
		c = call(b)
	} else {
		f, p := delivered(t, l.nodes[2], b)
		if len(p) != n {
			t.Fatal("wrong message size")
		}
		hash = sha256.Sum256(p)
		msg = id(f.b[240:])
		c = l.originate(2, receipt(msg, hash), msg, hash)
	}
	d := relay(c, 1)
	if sender == "go" {
		_, ack := delivered(t, l.nodes[1], d)
		if !bytes.Equal(ack, receipt(msg, hash)) {
			t.Fatal("wrong receipt")
		}
	} else if !bytes.Equal(call(d), hash[:]) {
		t.Fatal("wrong digest")
	}
	stdin.Close()
	if scanner.Scan() || scanner.Err() != nil {
		t.Fatal("unexpected output")
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatal(err)
	}
	result := trace{Sender: sender, Relay: router, Size: n, Digest: hex.EncodeToString(hash[:])}
	for _, frame := range [][]byte{a, b, c, d} {
		result.Frames = append(result.Frames, hex.EncodeToString(frame))
	}
	return result
}

func TestMixedExchange(t *testing.T) {
	r, raw := fixture(t)
	keys := signingKeys(t, raw)
	var rows []trace
	for _, sender := range languages {
		for _, router := range languages {
			for _, n := range lengths {
				t.Log(sender, router, n)
				rows = append(rows, lab{t, actors(t, r), keys}.run(sender, router, n))
			}
		}
	}
	audit(t, r, rows)
	if path := os.Getenv("IPVX_OUTPUT"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewEncoder(f).Encode(rows)
		if closeErr := f.Close(); err != nil || closeErr != nil {
			t.Fatal("output failed")
		}
	}
}
