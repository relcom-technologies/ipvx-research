//go:build stacklab

// Independent code path for reading the public captures. All actors and
// these checks still have one author. No endpoint private keys are required.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

type liveReport struct {
	networkReport
	localReport
	Schedule   string
	Codec      string
	Expanded   string `json:"expanded_sha256"`
	Octets     int    `json:"ethernet_octets"`
	Encoded    int
	Early      bool
	Activation uint64 `json:"activation_ns"`
	Actors     map[string]struct {
		Heads       []string
		Readiness   map[string]linkDecision
		Counts      map[string]int
		Held        uint64  `json:"held_us"`
		Retry       uint64  `json:"duplicate_us"`
		Released    uint64  `json:"released_us"`
		Rounds      [][]int `json:"timed_rounds"`
		Idle        [][]int `json:"idle"`
		TimerOrigin int     `json:"timed_origin"`
		ReadyUS     int     `json:"ready_us"`
		Refusal     string
		Result      struct {
			Size                      int
			Digest, Stream, Signature string
		}
	}
	Support, Injection string
	ReadyFrames        int    `json:"ready_frames"`
	ReadyOctets        int    `json:"ready_octets"`
	ReadyHash          string `json:"ready_sha256"`
}

type observation struct {
	raw []byte
	us  uint64
}

func readObservations(t *testing.T, path, hash string, count int) []observation {
	t.Helper()
	buf, err := os.ReadFile(path)
	if err != nil || len(buf) < 24 || len(buf) > 24+count*1530 || hx(buf[:24]) != "d4c3b2a1020004000000000000000000ffff000001000000" ||
		sha256.Sum256(buf) != id(unhex(hash)) {
		t.Fatal("capture identity or length", err)
	}
	buf = buf[24:]
	le := binary.LittleEndian.Uint32
	var out []observation
	var last uint64
	for len(out) < count {
		if len(buf) < 16 {
			t.Fatal("truncated capture")
		}
		n := int(le(buf[8:]))
		us := uint64(le(buf))*1000000 + uint64(le(buf[4:]))
		if le(buf) == 0 || le(buf[4:]) >= 1000000 || us < last || n < 60 || n > 1514 || n != int(le(buf[12:])) || n+16 > len(buf) {
			t.Fatal("capture record")
		}
		out = append(out, observation{buf[16 : 16+n : 16+n], us})
		buf, last = buf[16+n:], us
	}
	if len(buf) != 0 {
		t.Fatal("trailing records")
	}
	return out
}

func liveIssuer(t *testing.T, dir, schedule string) (liveReport, names.BootTrust, []names.LinkHead, []observation) {
	t.Helper()
	buf, err := os.ReadFile(filepath.Join(dir, "report.json"))
	var r liveReport
	if err != nil || json.Unmarshal(buf, &r) != nil || r.Schedule != schedule || len(r.Boot.Pins) != 4 || len(r.Trust.Witnesses) != 4 ||
		!(r.Size == 8193 || r.Size == 1000000 && !r.Early) {
		t.Fatal("report")
	}
	var p names.BootTrust
	if schedule == "STACK-010" {
		p = localIssuer(t, dir, r)
	} else {
		p = newActor(3).trust
		for i := range 4 {
			p.Witnesses[i] = [32]byte(unhex(r.Trust.Witnesses[i]))
			p.Devices[i] = [32]byte(unhex(r.Boot.Pins[strconv.Itoa(i+1)]))
		}
	}
	count := 18
	if r.Early {
		count = 15
	}
	boot := readObservations(t, filepath.Join(dir, "boot.pcap"), r.Boot.Hash, count)
	var wires [][]byte
	for _, o := range boot {
		wires = append(wires, o.raw)
	}
	verify := func(in [][]byte) ([]names.LinkHead, error) {
		return p.VerifyRenewal(in, r.Source, r.Early, epoch+60, true)
	}
	history, err := verify(wires)
	if err != nil || history[0].Time != epoch {
		t.Fatal("issuer history", err)
	}
	if schedule == "STACK-010" {
		checkForeignRoots(t, dir, p, wires, r.Source)
		r.expected = localStream(t, r, history)
	}
	for n := 1; n <= 4; n++ {
		labels := r.Actors[strconv.Itoa(n)].Heads
		expected := len(history)
		if n == 3 {
			expected = 1
		}
		if len(labels) != expected {
			t.Fatal("actor heads")
		}
		for i, key := range labels {
			if key != hx(history[i].Identity[:]) {
				t.Fatal("reported identity")
			}
		}
	}
	if _, err := p.VerifyRenewal(wires, r.Source, r.Early, epoch+60, false); err == nil {
		t.Fatal("untrusted time")
	}
	if _, err := p.VerifyRenewal(wires, 3-r.Source, r.Early, epoch+60, true); err == nil {
		t.Fatal("wrong withdrawal")
	}
	if !r.Early {
		if _, err := p.NextLinkHead(wires[14], 4, history[0].Keys[3], history[0], epoch+60); err == nil {
			t.Fatal("legacy profile accepted refresh")
		}
		if _, err := p.RenewLinkHead(wires[15], 4, history[0].Keys[3], history[0], epoch+60); err == nil {
			t.Fatal("skipped refresh")
		}
		bad := append([][]byte(nil), wires...)
		bad[14] = bytes.Clone(bad[14])
		bad[14][140] ^= 1
		if _, err := verify(bad); err == nil {
			t.Fatal("altered signed statement")
		}
	}
	return r, p, history, boot
}

// Taps on different ports may wake in any order. Recover per-port FIFOs
// and pair each broadcast HELLO with exactly one matching challenge.
type lane [2]int

func livePhase(t *testing.T, r liveReport, p names.BootTrust, heads []names.LinkHead, phase int,
	data []observation, unique map[id]bool) {
	t.Helper()
	lanes := map[lane][]observation{}
	answers := map[id]int{}
	for _, o := range data {
		f, code := decode(o.raw, p.Profile[:])
		if code != "" {
			t.Fatal("decoding", code)
		}
		if f.kind == 2 {
			challenge := id(f.b[80:])
			if answers[challenge] != 0 {
				t.Fatal("ambiguous response")
			}
			answers[challenge] = int(o.raw[11])
		}
	}
	for _, o := range data {
		a, b := int(o.raw[11]), int(o.raw[5])
		if o.raw[20] == 1 {
			nonce := id(o.raw[14+44+40:])
			b = answers[nonce]
			delete(answers, nonce)
			if b == 0 {
				t.Fatal("unanswered hello")
			}
		}
		lanes[lane{a, b}] = append(lanes[lane{a, b}], o)
	}
	if len(answers) != 0 {
		t.Fatal("unbound replies")
	}
	cp := func(h names.LinkHead) checkpoint {
		return checkpoint{Number: h.Height, Timestamp: h.Time, Root: hx(h.State[:]), Block: hx(h.Identity[:])}
	}
	views := map[int]*state{}
	for n := 1; n <= 4; n++ {
		s := (&actor{n: 3, trust: p}).initial(heads[phase], cp(heads[phase]))
		s.local = nft(uint64(n))
		views[n] = s
	}
	next := func(a, b int, k byte) *frame {
		t.Helper()
		path := lane{a, b}
		if len(lanes[path]) == 0 {
			t.Fatal("missing frame", a, b, k)
		}
		o := lanes[path][0]
		lanes[path] = lanes[path][1:]
		s := views[b]
		s.test.Now = epoch + (max(o.us, r.Activation/1000)-r.Activation/1000)/1000000
		f, code := decode(o.raw, s.profile)
		if code != "" || f.kind != k || !bytes.Equal(f.srcMAC, mac(a)) || k >= 4 && f.seq != s.floors[f.session]+1 {
			t.Fatal("link order or kind", a, b, k, code)
		}
		if k <= 4 {
			if _, why := s.receive(o.raw); why != "" {
				t.Fatal("control admission", why)
			}
		}
		return f
	}
	pairs := []lane{{1, 3}, {3, 2}, {2, 4}, {4, 1}}
	relays := []int{3, 4}
	if phase == 1 {
		pairs = []lane{{4, 1}, {4, 2}}
		relays = []int{4}
	}
	for _, link := range pairs {
		a, b := link[0], link[1]
		hello := next(a, b, 1)
		views[a].hello, views[b].hello = hello.b, hello.b
		challenge := next(b, a, 2)
		views[b].challenge = challenge.b
		confirm := next(a, b, 3)
		if !bytes.Equal(challenge.b[:280], confirm.b[:280]) || unique[confirm.session] {
			t.Fatal("session binding")
		}
		unique[confirm.session] = true
		for _, n := range link {
			views[n].sessions[confirm.session] = session{ID: hx(confirm.session[:]), Transcript: hx(confirm.b[:248]), Expiry: confirm.expires}
		}
	}
	advertise := func() {
		for a := 1; a <= 2; a++ {
			for _, via := range relays {
				origin := next(a, via, 4)
				suffix := next(via, 3-a, 4)
				if timedSchedule(r.Schedule) {
					nonce := id(origin.b[120:])
					if nonce == (id{}) || unique[nonce] || !bytes.Equal(origin.b[120:168], suffix.b[120:168]) {
						t.Fatal("stale or changed route announcement")
					}
					unique[nonce] = true
				}
				if len(origin.path) != 1 || len(suffix.path) != 2 || !bytes.Equal(origin.b[212:276], suffix.b[356:420]) {
					t.Fatal("route extension")
				}
			}
		}
	}
	advertise()
	packet := func(a, via, b int, k byte, stop, revoke bool) *frame {
		t.Helper()
		var first *frame
		for i, link := range []lane{{a, via}, {via, b}} {
			s := views[link[1]]
			f := next(link[0], link[1], k)
			if len(f.path) != 3 || f.hop[40] != byte(i) || f.path[0] != nft(uint64(a)) || f.path[1] != nft(uint64(via)) || f.path[2] != nft(uint64(b)) {
				t.Fatal("path")
			}
			from, to, exp, code := s.envelope(f)
			if code != "" || s.valid(f, exp) != "" || s.member(f.sender, from, nil, 0) != "" || s.member(s.local, to, nil, 0) != "" ||
				!s.neighbors(f.sender, s.local) {
				t.Fatal("link validation", code)
			}
			if revoke {
				if s.path(f) != denied {
					t.Fatal("probe passed")
				}
				return f
			}
			if why := s.path(f); why != "" {
				t.Fatal("transit", why)
			}
			if i == 0 {
				first = f
				token := id(f.b[272:])
				if unique[token] {
					t.Fatal("reused packet")
				}
				unique[token] = true
				if stop {
					return f
				}
			} else if !bytes.Equal(first.immutable, f.immutable) {
				t.Fatal("relay change")
			}
		}
		return first
	}
	src, dst := int(r.Source), 3-int(r.Source)
	total := (r.Size + 127) / 128
	k := total / 2
	retries, duplicates := 1, 1
	if r.Schedule == "STACK-007" || r.Schedule == "STACK-008" || timedSchedule(r.Schedule) || r.Schedule == "COMPACT-002" || r.Schedule == "COMPACT-004" {
		retries, duplicates = 8, 4
	}
	loss := k + retries
	begin, end, via := 0, loss, 3
	if phase == 1 {
		begin, end, via = loss, total, 4
	}
	match := func(a, b *frame) {
		if id(a.b[240:]) != id(b.b[240:]) || id(a.b[304:]) != id(b.b[304:]) {
			t.Fatal("message binding")
		}
	}
	interval := 512
	if r.Schedule == "STACK-008" && r.Size == 1000000 {
		interval = 256
	}
	for index := begin; index < end; index++ {
		if timedSchedule(r.Schedule) {
			// Discover each round from the captured FIFO. Peer reports
			// are cross-checked separately, never used to order packets.
			for q := lanes[lane{src, via}]; len(q) > 0 && q[0].raw[20] == 4; q = lanes[lane{src, via}] {
				if phase == 0 && index >= k {
					t.Fatal("renewal inside loss window")
				}
				advertise()
			}
		} else if index > begin && (index-begin)%interval == 0 {
			advertise()
		}
		if phase == 0 && index >= k {
			reached := index < k+duplicates
			first := packet(src, 3, dst, 5, !reached, false)
			if r.expected != nil {
				checkLocalRequest(t, first, r.expected.part(index*chunk))
			}
			if reached {
				match(first, packet(dst, 3, src, 6, true, false))
			}
			match(first, packet(src, 4, dst, 5, false, false))
			match(first, packet(dst, 4, src, 6, false, false))
			continue
		}
		if phase == 1 && index == begin+16 && r.Schedule == "COMPACT-002" && (r.Codec == "data" || r.Codec == "receipt") {
			original := packet(src, via, dst, 5, r.Codec == "data", false)
			if r.Codec == "receipt" {
				match(original, packet(dst, via, src, 6, true, false))
			}
			match(original, packet(src, via, dst, 5, false, false))
			match(original, packet(dst, via, src, 6, false, false))
			continue
		}
		first := packet(src, via, dst, 5, false, false)
		if r.expected != nil {
			checkLocalRequest(t, first, r.expected.part(index*chunk))
		}
		if index == 0 && r.Schedule == "STACK-008" {
			// Two distinct requests and two receipts bound to one
			// message. packet also checks unique packet IDs and hop order.
			match(first, packet(src, via, dst, 5, false, false))
			match(first, packet(dst, via, src, 6, false, false))
		}
		match(first, packet(dst, via, src, 6, false, false))
	}
	if phase == 1 {
		view := views[4]
		last := cp(heads[2])
		view.test.L = &last
		key := ruleKey(src, dst)
		policy := view.policies[key]
		policy.current.Status, policy.current.Version = 2, 2
		view.policies[key] = policy
		probe := packet(src, 4, dst, 5, true, true)
		if r.expected != nil {
			checkLocalRequest(t, probe, []byte("revocation check"))
		}
	}
	for _, q := range lanes {
		if len(q) != 0 {
			t.Fatal("extra frames")
		}
	}
}

func TestEthernetDuplex(t *testing.T) {
	reviewMatrix(t, "STACK-006", "IPVX_DUPLEX_CAPTURES")
}

func TestEthernetWindowReplay(t *testing.T) {
	reviewMatrix(t, "STACK-007", "IPVX_WINDOW_CAPTURES")
}

func TestEthernetDelayedReplay(t *testing.T) {
	reviewMatrix(t, "STACK-008", "IPVX_DELAY_CAPTURES")
}

func reviewMatrix(t *testing.T, schedule, captures string) {
	root := filepath.Join("..", "..", strings.ToLower(schedule), "evidence")
	dirs, err := os.ReadDir(root)
	expected := 20
	if schedule == "COMPACT-002" {
		expected = 28
	} else if schedule == "COMPACT-004" {
		expected = 40
	} else if schedule == "STACK-008" {
		expected = 3
	} else if timedSchedule(schedule) {
		expected = 6
	}
	if err != nil || len(dirs) != expected {
		t.Fatal("evidence matrix", err)
	}
	for _, item := range dirs {
		t.Run(item.Name(), func(t *testing.T) {
			dir := filepath.Join(root, item.Name())
			r, p, heads, boot := liveIssuer(t, dir, schedule)
			count, split := 294, 155
			if schedule == "STACK-007" || schedule == "COMPACT-002" || schedule == "COMPACT-004" {
				count, split = 307, 196
			}
			if r.Early {
				count = split
			}
			if strings.HasSuffix(item.Name(), "-1000000") {
				if r.Size != 1000000 {
					t.Fatal("large report")
				}
				base := os.Getenv(captures)
				if base == "" {
					t.Log("issuer only")
					return
				}
				dir = filepath.Join(base, item.Name())
				count, split = 31370, 15707
				if schedule == "STACK-007" || schedule == "COMPACT-002" || schedule == "COMPACT-004" {
					count, split = 31383, 15748
				}
			}
			if schedule == "COMPACT-002" {
				count += extraTraffic(t, r)
			}
			if schedule == "STACK-008" {
				a, b, primary := r.Actors["1"], r.Actors["2"], r.Actors["3"]
				chunks := (r.Size + 127) / 128
				if r.Early || r.Source != 1 || a.Counts["DUPLICATE_RECEIPT"] != 1 || a.Counts["RECEIPT"] != chunks ||
					b.Counts["DUPLICATE"] != 5 || b.Counts["NEW"] != chunks || primary.Held > primary.Retry ||
					primary.Retry < 999000 || primary.Retry >= 2000000 || primary.Retry > primary.Released {
					t.Fatal("delayed completion accounting")
				}
				count, split = 311, 200
				if r.Size == 1000000 {
					count, split = 31483, 15816
				}
			}
			if timedSchedule(schedule) {
				count, split = timedCounts(t, r)
			}
			data := readObservations(t, filepath.Join(dir, "transfer.pcap"), r.Hash, count)
			if timedSchedule(schedule) {
				verifyTimers(t, r, data, split)
			}
			if schedule == "COMPACT-002" {
				expandCapture(t, r, p.Profile[:], data, split)
			} else if schedule == "COMPACT-004" {
				control := readObservations(t, filepath.Join(dir, "ready.pcap"), r.ReadyHash, r.ReadyFrames)
				checkNegotiation(t, r, p.Profile[:], heads[0].Keys, data, control, split)
			}
			if data[0].us < boot[11].us || data[split-1].us > boot[12].us || (!r.Early && (data[split].us < boot[14].us || data[count-1].us > boot[15].us)) {
				t.Fatal("phase order")
			}
			unique := map[id]bool{}
			livePhase(t, r, p, heads, 0, data[:split], unique)
			if !r.Early {
				livePhase(t, r, p, heads, 1, data[split:], unique)
			}
			if schedule == "STACK-007" {
				checkCompact(t, item.Name(), r, p.Profile[:], data)
			}
		})
	}
}
