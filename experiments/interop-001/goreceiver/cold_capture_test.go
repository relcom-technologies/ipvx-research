//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

type coldInput struct {
	ID                 int
	Slot               byte
	Local, Policy, Old string
	Events             []struct{ Proof, Successor string }
}

type coldFixture struct {
	ports  []coldInput
	fork   []byte
	active names.BootTrust
	head   names.LinkHead
}

func coldInputs(t *testing.T) coldFixture {
	t.Helper()
	const digest = "2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df"
	raw, err := os.ReadFile(filepath.Join("..", "..", "interop-004", "cases.json"))
	sum := sha256.Sum256(raw)
	var request struct{ Cases []coldInput }
	if err != nil || hx(sum[:]) != digest || json.Unmarshal(raw, &request) != nil || len(request.Cases) != 40 {
		t.Fatal("pinned cold-start histories", err)
	}
	var f coldFixture
	f.active, f.head = gateCheckpoint(t)
	for _, number := range []int{2, 12, 32, 36} {
		c := request.Cases[number-1]
		if c.ID != number || c.Slot != byte(number/10+1) || len(c.Events) < 2 {
			t.Fatal("cold-start port", number)
		}
		if number == 36 {
			f.fork = unhex(c.Events[1].Proof)
		} else {
			f.ports = append(f.ports, c)
		}
	}
	return f
}

// Case 36 names a different target without supplying a successor state.
// Verify its two signed quorums against the same already authenticated
// policy and keys as the accepted certificate on S.
func (f coldFixture) conflict(t *testing.T, before names.BootTrust, accepted, wire []byte) {
	t.Helper()
	if len(wire) != 14+766 || !bytes.Equal(wire[:14], accepted[:14]) || !bytes.Equal(wire[14:], f.fork) {
		t.Fatal("conflict envelope")
	}
	cert := wire[14:]
	if !bytes.Equal(cert[:284], accepted[14:14+284]) || zero(cert[284:316]) ||
		id(cert[284:]) == id(cert[76:]) || id(cert[284:]) == f.head.Identity {
		t.Fatal("expected a different target under the same authorization")
	}
	signatures := cert[316:]
	for i, role := range []string{"old", "new"} {
		keys := [2][4][32]byte{before.Witnesses, f.active.Witnesses}[i]
		if signatures[0] != byte(15-i) {
			t.Fatal("conflict quorum", role)
		}
		signatures = signatures[1:]
		msg := append([]byte("IPvX/BOOTSTRAP-004/"+role+"\x00"), cert[:316]...)
		for _, k := range keys[i:] {
			if !ed25519.Verify(k[:], msg, signatures[:64]) {
				t.Fatal("conflict signature", role)
			}
			signatures = signatures[64:]
		}
	}
	if len(signatures) != 0 {
		t.Fatal("trailing conflict data")
	}
}

func (f coldFixture) startup(t *testing.T, action string, boot []observation, seen map[id]bool) {
	t.Helper()
	for i := 1; i < len(boot); i++ {
		if boot[i].us <= boot[i-1].us {
			t.Fatal("bootstrap capture order", i)
		}
	}
	for i, c := range f.ports {
		slot := c.Slot
		local, policy := unhex(c.Local), unhex(c.Policy)
		before, err := names.LocalBootTrust(local)
		if err != nil || before.Profile != f.active.Profile || before.Devices != f.active.Devices {
			t.Fatal("local pins", slot, err)
		}
		frames := boot[5*i:]
		q, reply := frames[0].raw, frames[1].raw
		link := []byte{2, 1, 0, 0, 0, slot, 2, 1, 0, 0, 0, 5, 0x88, 0xb5}
		if len(q) != 83 || !bytes.Equal(q[:14], link) || string(q[14:18]) != "IXQ2" || q[18] != slot ||
			id(q[19:]) != before.Profile || zero(q[51:]) || seen[id(q[51:])] {
			t.Fatal("challenge or reused nonce", slot)
		}
		seen[id(q[51:])] = true
		if len(reply) != 211 || !bytes.Equal(reply[:6], link[6:12]) || !bytes.Equal(reply[6:12], link[:6]) ||
			!bytes.Equal(reply[12:14], link[12:]) || string(reply[14:18]) != "IXE2" || !bytes.Equal(reply[18:83], q[18:]) ||
			sha256.Sum256(reply[83:147]) != before.Devices[slot-1] ||
			!ed25519.Verify(reply[83:115], append([]byte("IPvX/BOOTSTRAP-002/enroll\x00"), reply[14:147]...), reply[147:]) {
			t.Fatal("enrollment signature or pin", slot)
		}
		keys := [2][32]byte{[32]byte(reply[83:]), [32]byte(reply[115:])}
		old, envelope, next := frames[2].raw, frames[3].raw, frames[4].raw
		if !bytes.Equal(old, unhex(c.Old)) || !bytes.Equal(envelope, append(link, unhex(c.Events[1].Proof)...)) {
			t.Fatal("unexpected D1 or IXR4", slot)
		}
		first, err := before.NextLinkHead(old, slot, keys, names.LinkHead{}, epoch)
		if err != nil || first.Keys != f.head.Keys || first.Time != epoch {
			t.Fatal("D1 roster", slot, err)
		}
		expected := unhex(c.Events[0].Successor)
		broken := action == "untrusted" && slot == 2
		if broken {
			bad := bytes.Clone(expected)
			bad[len(bad)-1] ^= 1
			ids, err := names.RotateWitnesses(local, policy, old, next, envelope[14:], slot, epoch+10, true)
			if !bytes.Equal(next, bad) || err == nil || ids != [2][32]byte{} {
				t.Fatal("expected rejected D2 with one changed bit")
			}
			// Positive control only. The capture ends at B's invalid frame.
			next = expected
		}
		ids, err := names.RotateWitnesses(local, policy, old, next, envelope[14:], slot, epoch+10, true)
		if err != nil || !bytes.Equal(next, expected) || ids != [2][32]byte{first.Identity, f.head.Identity} {
			t.Fatal("D2 or witness handover", slot, err)
		}
		if broken {
			return
		}
		if action == "interrupted" && slot == 4 {
			f.conflict(t, before, envelope, frames[5].raw)
		}
	}
}

func coldCapture(t *testing.T, dir, file, digest string, count int) []observation {
	t.Helper()
	if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size || hx(b) != digest {
		t.Fatal("missing or malformed digest", file)
	}
	return readObservations(t, filepath.Join(dir, file), digest, count)
}

func TestEthernetColdNavigationReplay(t *testing.T) {
	f, html := coldInputs(t), pinnedPage(t)
	seen := map[id]bool{}
	requests := map[[16]byte]bool{}
	for _, worker := range []string{"python", "go"} {
		for _, step := range []struct {
			action, name string
			boot, data   int
		}{
			{"first", "page", 15, 164}, {"interrupted", "cut", 16, 17},
			{"reopened", "page", 15, 164}, {"untrusted", "", 10, 0},
		} {
			if !t.Run(worker+"/"+step.action, func(t *testing.T) {
				dir := filepath.Join("..", "..", "content-003", "evidence", worker, step.action)
				files := map[string]bool{"boot.pcap": true, "report.json": true, "progress.jsonl": true}
				if step.data > 0 {
					files[step.name+".pcap"] = true
				}
				if step.name == "page" {
					files["received.html"] = true
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != len(files) {
					t.Fatal("unexpected evidence set", err)
				}
				for _, entry := range entries {
					if !files[entry.Name()] || !entry.Type().IsRegular() {
						t.Fatal("unexpected evidence file", entry.Name())
					}
				}
				raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
				var report struct {
					Worker    string
					Bootstrap struct{ SHA256 string }
					Cases     map[string]pageTrial
				}
				if err != nil || json.Unmarshal(raw, &report) != nil || report.Worker != worker || report.Cases == nil {
					t.Fatal("cold navigation report", err)
				}
				boot := coldCapture(t, dir, "boot.pcap", report.Bootstrap.SHA256, step.boot)
				f.startup(t, step.action, boot, seen)
				if step.data == 0 {
					if len(report.Cases) != 0 {
						t.Fatal("unexpected traffic after bad D2")
					}
					return
				}
				row, ok := report.Cases[step.name]
				if !ok || len(report.Cases) != 1 {
					t.Fatal("wrong traffic case")
				}
				data := coldCapture(t, dir, step.name+".pcap", row.SHA256, step.data)
				if boot[14].us >= data[0].us || (step.name == "cut" && data[len(data)-1].us >= boot[15].us) {
					t.Fatal("bootstrap, traffic and conflict order")
				}
				views := pageViews(t, f.active, f.head, data, seen)
				token := replayPage(t, views, data, seen, html, step.name, row)
				if requests[token] {
					t.Fatal("reused request")
				}
				requests[token] = true
				if step.name == "page" {
					output, err := os.ReadFile(filepath.Join(dir, "received.html"))
					if err != nil || !bytes.Equal(output, html) {
						t.Fatal("page output mismatch", err)
					}
				}
			}) {
				return
			}
		}
	}
}
