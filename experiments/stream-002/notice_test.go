package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"
)

// Only the offline lab fixtures have access to this public test seed.
func signNoticeTest(body []byte) []byte {
	seed := sha256.Sum256([]byte("IPvX/STREAM-004/issuer"))
	msg := append([]byte("IPvX/STREAM-004/revision\x00"), body...)
	return append(body, ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), msg)...)
}

func noticeTest(t *testing.T, source int) (*NoticeGate, map[string][]byte) {
	t.Helper()
	// State roots for base, 1->2 revoked and 2->1 revoked from policy.synthetic.
	roots := [...]string{
		"1ab4a1ac79af450368f095077b88ef1eb7166acb8cb7d7f6069d5ff73649f642",
		"903d3acce3f8db155636887dde7d3c6b3ddaf1dac67e0525669d78993c671680",
		"15d17091a5b5031996488a331499b355112c5ca14abf36fe230b03ddad3ce65a",
	}
	checkpoint := func(n uint64, parent []byte, change int) []byte {
		root, err := hex.DecodeString(roots[change])
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(append(bytes.Clone(parent), root...))
		p := binary.BigEndian.AppendUint64(nil, n)
		p = append(p, hash[:]...)
		p = append(p, root...)
		return binary.BigEndian.AppendUint64(p, 2_000_000_000)
	}
	profile := sha256.Sum256([]byte("IPvX/ROUTE-003/profile"))
	base := checkpoint(1, profile[:], 0)
	pair := [2][32]byte{sha256.Sum256([]byte{0}), sha256.Sum256([]byte{1})}
	public, err := hex.DecodeString("843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e")
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewNoticeGate(source, pair, base, public)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]byte{}
	for mode, change := range map[string]int{"base": 0, "keep": 0, "data": source, "ack": 3 - source} {
		p := append([]byte("IXR4"), profile[:]...)
		p = append(p, base...)
		p = append(p, byte(source))
		p = append(p, pair[0][:]...)
		p = append(p, pair[1][:]...)
		if mode == "base" {
			p = binary.BigEndian.AppendUint64(p, 1)
			p = append(p, base...)
		} else {
			p = binary.BigEndian.AppendUint64(p, 2)
			p = append(p, checkpoint(2, base[8:40], change)...)
		}
		for _, from := range []int{source, 3 - source} {
			id := sha256.Sum256([]byte(fmt.Sprintf("IPvX/ROUTE-003/connection/%d/%d", from, 3-from)))
			status := byte(1)
			if from == change {
				status = 2
			}
			p = append(p, id[:]...)
			p = binary.BigEndian.AppendUint64(p, uint64(status))
			p = append(p, status)
		}
		records[mode] = signNoticeTest(p)
	}
	clear(public)
	clear(base)
	return g, records
}

func rejectNotice(t *testing.T, g *NoticeGate, raw []byte) {
	t.Helper()
	before := *g
	if mode, err := g.Install(raw); err == nil || mode != "" || *g != before {
		t.Fatalf("invalid revision changed state or succeeded: %q, %v", mode, err)
	}
}

func TestNoticeGate(t *testing.T) {
	// SHA-256 of policy.issue(source, pair, mode) with the pair above.
	expected := map[string][2]string{
		"base": {"1f55515a8db047086f1df198167c50a55aa7e52fb39d92f9fc3d177a50057cf9", "8fb3efd7abdd35850b84b472f4c31bc32cc66150efe9b83ca68e945346939ceb"},
		"keep": {"b807526929aa1ccc47b21443f3eb9c5eebd368bef59705c1c7d75bf8c8f64295", "a1df01f5728e8b64d963f0b598143457c71e93e1b8bcebecf09b82eb04c5ed42"},
		"data": {"1983ebfb8965f3a97885f853460f1e9ef667b8e1d9870034f6db9573e3e71f5b", "82daf4c9173514bc9c76e52bee5981374e84ddd4f1d3c9ad87aeec20d0089028"},
		"ack":  {"48973085f4380dc661635763a8b51b2e79980e3386c18d5c648df19fcb7cc8c3", "299b73c31e01f24a4fb0c88c301a0d32f3e10fa899472e4ba5faa07f7b8a3cd7"},
	}
	for _, s := range []int{1, 2} {
		for _, mode := range []string{"keep", "data", "ack"} {
			g, r := noticeTest(t, s)
			for name, raw := range r {
				if fmt.Sprintf("%x", sha256.Sum256(raw)) != expected[name][s-1] {
					t.Fatalf("source %d %s differs from Python", s, name)
				}
			}
			if g.Allowed() || g.Revision() != 0 {
				t.Fatal("gate not closed initially")
			}
			rejectNotice(t, g, r[mode])
			if got, err := g.Install(r["base"]); err != nil || got != "base" || !g.Allowed() || g.Revision() != 1 {
				t.Fatalf("base: %s %v", got, err)
			}
			rejectNotice(t, g, r["base"])
			if got, err := g.Install(r[mode]); err != nil || got != mode || g.Allowed() != (mode == "keep") || g.Revision() != 2 {
				t.Fatalf("%s: %s %v", mode, got, err)
			}
			for _, raw := range r {
				rejectNotice(t, g, raw)
			}
		}
	}
}

func TestNoticePins(t *testing.T) {
	_, r := noticeTest(t, 1)
	base := r["base"][36:116]
	pair := [2][32]byte{sha256.Sum256([]byte{0}), sha256.Sum256([]byte{1})}
	key := sha256.Sum256([]byte("other issuer"))
	reject := func(s int, p [2][32]byte, c, k []byte) {
		t.Helper()
		if g, err := NewNoticeGate(s, p, c, k); g != nil || err == nil {
			t.Fatal("invalid configuration")
		}
	}
	reject(257, pair, base, key[:])
	reject(1, [2][32]byte{pair[0], pair[0]}, base, key[:])
	reject(1, [2][32]byte{pair[0], {}}, base, key[:])
	reject(1, pair, base, nil)
	reject(1, pair, base, make([]byte, 32))
	reject(1, pair, base[:79], key[:])
	for _, i := range []int{7, 8, 40, 79} {
		bad := bytes.Clone(base)
		bad[i] ^= 1
		reject(1, pair, bad, key[:])
	}
	other, err := NewNoticeGate(1, pair, base, key[:])
	if err != nil {
		t.Fatal(err)
	}
	rejectNotice(t, other, r["base"])
}

func TestNoticeAlterations(t *testing.T) {
	g, r := noticeTest(t, 1)
	for _, mode := range []string{"base", "data"} {
		raw := r[mode]
		rejectNotice(t, g, raw[:414])
		rejectNotice(t, g, append(bytes.Clone(raw), 0))
		bad := bytes.Clone(raw)
		bad[414] ^= 1
		rejectNotice(t, g, bad)
		// Re-sign individual changes to exercise validation beyond Ed25519.
		for _, i := range []int{0, 4, 36, 116, 117, 149, 188, 196, 197, 229, 268, 269, 308, 309, 310, 349, 350} {
			bad := bytes.Clone(raw[:351])
			bad[i] ^= 1
			rejectNotice(t, g, signNoticeTest(bad))
		}
		if mode == "base" {
			if _, err := g.Install(raw); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, v := range []byte{0, 2, 3} {
		bad := bytes.Clone(r["data"][:351])
		bad[349], bad[350] = v, v
		rejectNotice(t, g, signNoticeTest(bad))
	}
	// A signed no-change decision must retain the root, and vice versa.
	for _, m := range [][2]string{{"data", "keep"}, {"keep", "ack"}} {
		bad := bytes.Clone(r[m[0]][:351])
		copy(bad[189:269], r[m[1]][189:269])
		rejectNotice(t, g, signNoticeTest(bad))
	}
	if got, err := g.Install(r["ack"]); err != nil || got != "ack" || g.Allowed() {
		t.Fatal("valid revocation failed after malformed inputs")
	}
}

func TestNoticeFrame(t *testing.T) {
	_, r := noticeTest(t, 1)
	raw := r["ack"]
	link := Link{1, 3, [32]byte(bytes.Repeat([]byte{0x83}, 32))}
	f, err := NoticeFrame(link, raw)
	if err != nil || len(f) != 461 || fmt.Sprintf("%x", sha256.Sum256(f)) != "168bd3fcb63de71b7af3e91369618762bd778d3bbe1c6d998712615dff5b9245" {
		t.Fatalf("frame differs from Python HMAC fixture: %v", err)
	}
	if _, err := Check(f, link, [32]byte{1}, 1, 0, 1, 1); err == nil {
		t.Fatal("notice accepted as bulk")
	}
	out, err := ReadNotice(link, f)
	if err != nil || !bytes.Equal(raw, out) {
		t.Fatal("notice failed round trip")
	}
	next := Link{3, 2, sha256.Sum256([]byte("next"))}
	forwarded, err := NoticeFrame(next, out)
	if err != nil {
		t.Fatal(err)
	}
	out[0] ^= 1
	if got, err := ReadNotice(next, forwarded); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("forwarding changed issuer record")
	}
	reject := func(l Link, b []byte) {
		t.Helper()
		if got, err := ReadNotice(l, b); got != nil || err == nil {
			t.Fatal("unexpected frame accepted")
		}
	}
	reject(Link{}, f)
	reject(Link{3, 1, link.Key}, f)
	reject(Link{1, 3, next.Key}, f)
	reject(link, f[:460])
	reject(link, append(bytes.Clone(f), 0))
	for i := range f {
		f[i] ^= 1
		reject(link, f)
		f[i] ^= 1
	}
	if _, err := NoticeFrame(Link{}, raw); err == nil {
		t.Fatal("zero link")
	}
	if _, err := NoticeFrame(link, raw[:414]); err == nil {
		t.Fatal("short notice")
	}
	copy(f[14:], "IXB2")
	if _, err := NoticeFrame(link, f[14:429]); err == nil {
		t.Fatal("bad magic")
	}
	reject(link, wireMAC(link, f[:429], f[:429]))
}
