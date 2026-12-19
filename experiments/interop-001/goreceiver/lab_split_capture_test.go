//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

type enrollmentReport struct {
	Frames, Octets int
	Hash           string `json:"sha256"`
	Pins           map[string]string
	Counters       map[string][]int
}

// STACK-010-SPLIT uses two founding witness groups for the same roster.
// There is no single profile for the 12 issuer frames or the 8 HELLOs.
type splitReport struct {
	Schedule  string
	Languages map[string]string
	Profiles  []struct {
		Profile, Head string
		Hash          string `json:"local_sha256"`
	}
	Boot      enrollmentReport `json:"bootstrap"`
	Hash      string           `json:"pcap_sha256"`
	Binary    string           `json:"go_binary_sha256"`
	Deltas    map[string][]int `json:"link_deltas"`
	Removed   bool             `json:"links_removed"`
	Operators *bool            `json:"independent_operators"`
	Finality  *bool            `json:"live_finality"`
	Refusals  [][]any
}

func splitPins(t *testing.T, dir string, r splitReport) [2]names.BootTrust {
	t.Helper()
	var roots [2]names.BootTrust
	number := sha256.Sum256([]byte("STACK-010 network"))
	registry := sha256.Sum256([]byte("STACK-010 registry"))
	seen := map[[32]byte]bool{}
	for i, name := range []string{"local.bin", "relays.bin"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		p, err := names.LocalBootTrust(b)
		digest := sha256.Sum256(b)
		if err != nil || !bytes.Equal(b[4:36], number[:]) || !bytes.Equal(p.Registry[:], registry[:20]) ||
			hx(digest[:]) != r.Profiles[i].Hash || hx(p.Profile[:]) != r.Profiles[i].Profile {
			t.Fatal("local trust", name, err)
		}
		for _, k := range p.Witnesses {
			if seen[k] {
				t.Fatal("overlapping witness sets")
			}
			seen[k] = true
		}
		roots[i] = p
	}
	if roots[0].Devices != roots[1].Devices || roots[0].Profile == roots[1].Profile {
		t.Fatal("expected identical device pins and distinct profiles")
	}
	return roots
}

// The full four-port enrollment verifier assumes one trust root. Check
// each challenge and reply against the pins of its own slot instead.
func checkEnrollment(t *testing.T, roots [2]names.BootTrust, r enrollmentReport, boot []observation, seen map[id]bool) [4][2][32]byte {
	t.Helper()
	var roster [4][2][32]byte
	counters := map[string][]int{}
	octets := 0
	for i := range roster {
		slot, p := byte(i+1), roots[i/2]
		q, resp := boot[2*i].raw, boot[2*i+1].raw
		link := []byte{2, 1, 0, 0, 0, slot, 2, 1, 0, 0, 0, 5, 0x88, 0xb5}
		if len(q) != 83 || !bytes.Equal(q[:14], link) || string(q[14:18]) != "IXQ2" || q[18] != slot ||
			[32]byte(q[19:]) != p.Profile || seen[id(q[51:])] {
			t.Fatal("enrollment challenge", slot)
		}
		seen[id(q[51:])] = true
		if len(resp) != 211 || !bytes.Equal(resp[:6], link[6:12]) || !bytes.Equal(resp[6:12], link[:6]) ||
			!bytes.Equal(resp[12:14], link[12:]) || string(resp[14:18]) != "IXE2" || !bytes.Equal(resp[18:83], q[18:]) ||
			sha256.Sum256(resp[83:147]) != p.Devices[i] || r.Pins[strconv.Itoa(i+1)] != hx(p.Devices[i][:]) ||
			!ed25519.Verify(resp[83:115], append([]byte("IPvX/BOOTSTRAP-002/enroll\x00"), resp[14:147]...), resp[147:]) {
			t.Fatal("signed enrollment reply", slot)
		}
		roster[i] = [2][32]byte{[32]byte(resp[83:]), [32]byte(resp[115:])}
		frames, sent := 1, len(q)
		for _, o := range boot[8:] {
			if o.raw[5] == slot {
				frames++
				sent += len(o.raw)
			}
		}
		octets += sent + len(resp)
		counters[fmt.Sprintf("ibc%d", slot)] = []int{1, len(resp), frames, sent, 0, 0}
		counters[fmt.Sprintf("iba%d", slot)] = []int{frames, sent, 1, len(resp), 0, 0}
	}
	if r.Frames != len(boot) || r.Octets != octets || !reflect.DeepEqual(r.Counters, counters) {
		t.Fatal("issuer counters")
	}
	return roster
}

func TestEthernetSplitReplay(t *testing.T) {
	dir := filepath.Join("..", "..", "stack-010", "split")
	body, err := os.ReadFile(filepath.Join(dir, "report.json"))
	var r splitReport
	if err != nil || json.Unmarshal(body, &r) != nil || r.Schedule != "STACK-010-SPLIT" || !r.Removed ||
		r.Operators == nil || *r.Operators || r.Finality == nil || *r.Finality || len(r.Profiles) != 2 || len(r.Boot.Pins) != 4 ||
		r.Binary != "eb0f0127c6048bbdfc90d3aff84b4fc2953ade5dabbc8c3a9f5c182c14b1b4da" ||
		!maps.Equal(r.Languages, map[string]string{"1": "go", "2": "python", "3": "go", "4": "python"}) {
		t.Fatal("split report", err)
	}
	for _, s := range []string{r.Hash, r.Boot.Hash} {
		if b, err := hex.DecodeString(s); err != nil || len(b) != sha256.Size || s != hx(b) {
			t.Fatal("invalid capture digest")
		}
	}
	roots := splitPins(t, dir, r)
	boot := readObservations(t, filepath.Join(dir, "boot.pcap"), r.Boot.Hash, 12)
	seen := map[id]bool{{}: true}
	roster := checkEnrollment(t, roots, r.Boot, boot, seen)
	var heads [2]names.LinkHead
	views := map[int]*state{}
	for i, keys := range roster {
		n, group := i+1, i/2
		p := roots[group]
		h, err := p.NextLinkHead(boot[8+i].raw, byte(n), keys, names.LinkHead{}, epoch)
		if err != nil || h.Height != 1 || h.Time != epoch || h.Withdrawn != 0 || h.Keys != roster ||
			hx(h.Identity[:]) != r.Profiles[group].Head || (i%2 != 0 && heads[group] != h) {
			t.Fatal("signed initial checkpoint or roster", n, err)
		}
		if _, err := roots[1-group].NextLinkHead(boot[8+i].raw, byte(n), keys, names.LinkHead{}, epoch); err == nil {
			t.Fatal("foreign checkpoint accepted", n)
		}
		heads[group] = h
		cp := checkpoint{Number: h.Height, Timestamp: h.Time, Block: hx(h.Identity[:]), Root: hx(h.State[:])}
		// Build from public data only. No decryption key is needed.
		views[n] = (&actor{n: 3, trust: p}).initial(h, cp)
		views[n].local = nft(uint64(n))
	}
	if heads[0].Identity == heads[1].Identity || heads[0].State != heads[1].State {
		t.Fatal("expected distinct signed heads for the same registry state")
	}

	links := []lane{{1, 3}, {3, 1}, {3, 2}, {2, 3}, {2, 4}, {4, 2}, {4, 1}, {1, 4}}
	data := readObservations(t, filepath.Join(dir, "transfer.pcap"), r.Hash, len(links))
	if len(r.Refusals) != len(links) || data[0].us < boot[len(boot)-1].us {
		t.Fatal("HELLO count or phase order")
	}
	counters := map[string][]int{}
	for i, link := range links {
		a, b := link[0], link[1]
		raw := data[i].raw
		f, code := decode(raw, views[a].profile)
		if code != "" || f.kind != 1 || id(f.b) != nft(uint64(a)) || !bytes.Equal(f.srcMAC, mac(a)) || seen[id(f.b[40:])] {
			t.Fatal("HELLO identity or nonce", link)
		}
		seen[id(f.b[40:])] = true
		if action, code := views[a].receive(raw); action != "PENDING_CHALLENGE" || code != "" {
			t.Fatal("HELLO invalid in sender profile", link, code)
		}
		bad := bytes.Clone(raw)
		bad[len(bad)-1] ^= 1
		if _, code := views[a].receive(bad); code != auth {
			t.Fatal("altered HELLO signature", link)
		}
		if action, code := views[b].receive(raw); action != "" || code != "PROFILE_MISMATCH" ||
			!reflect.DeepEqual(r.Refusals[i], []any{float64(a), float64(b), code}) {
			t.Fatal("foreign HELLO refusal", link)
		}
		counters[device(a, b)] = []int{1, len(raw), 1, len(raw), 0, 0}
	}
	if !reflect.DeepEqual(counters, r.Deltas) {
		t.Fatal("data counters")
	}
}
