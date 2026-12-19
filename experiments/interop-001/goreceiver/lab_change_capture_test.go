//go:build stacklab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

// STACK-011 repeats the timed workload across a witness handover. All
// signatures are checked against local inputs and actual issuer packets.
// The report only supplies observations to corroborate against the taps.
type changeTelemetry struct {
	Binary     string                     `json:"go_binary_sha256"`
	PolicyHash string                     `json:"policy_sha256"`
	Removed    bool                       `json:"links_removed"`
	Operators  *bool                      `json:"independent_operators"`
	Finality   *bool                      `json:"live_finality"`
	Frames     int                        `json:"full_frames"`
	Loss       int                        `json:"loss_chunk"`
	Boot       enrollmentReport           `json:"bootstrap"`
	Trust      map[string]json.RawMessage `json:"test_trust"`
	Actors     map[string]struct {
		Rotation     map[string]int64
		Stopped      int64 `json:"stopped_us"`
		Resumed      int64 `json:"resumed_us"`
		Complete     int64 `json:"complete_us"`
		LostData     int   `json:"lost_data"`
		LostReceipts int   `json:"lost_receipts"`
		Prefix       int
	}
	Times  map[string]int64
	Deltas map[string][]int `json:"link_deltas"`
}

func checkChangeClaim(t *testing.T, data json.RawMessage, frame []byte, head names.LinkHead) {
	t.Helper()
	var claim struct {
		Record   string
		Registry map[string]any
		Proofs   map[string]string
	}
	if json.Unmarshal(data, &claim) != nil || claim.Record != hx(frame[22:383]) ||
		!maps.Equal(claim.Proofs, map[string]string{"one.lab": hx(frame[639:789]), "two.lab": hx(frame[789:])}) {
		t.Fatal("reported checkpoint or name proof")
	}
	canonical, err := json.Marshal(claim.Registry)
	if err != nil || sha256.Sum256(canonical) != head.State {
		t.Fatal("reported registry")
	}
}

// A negative control must itself be a valid statement by the retired
// group. It has the same body, roster and name proofs as the accepted
// frame. Only the signatures differ.
func changePair(t *testing.T, old, current names.BootTrust, before names.LinkHead,
	retired, accepted []byte, slot, selector byte) names.LinkHead {
	t.Helper()
	keys := before.Keys[slot-1]
	if len(retired) != 939 || len(accepted) != 939 || retired[190] != 7 ||
		!bytes.Equal(retired[:191], accepted[:191]) || !bytes.Equal(retired[383:], accepted[383:]) {
		t.Fatal("inconsistent signed pair", slot)
	}
	first, err := old.RenewLinkHead(retired, slot, keys, before, epoch+60)
	if err != nil || first.Withdrawn != selector {
		t.Fatal("invalid retired-key control", slot, err)
	}
	second, err := current.RenewLinkHead(accepted, slot, keys, before, epoch+60)
	if err != nil || first != second {
		t.Fatal("successor checkpoint", slot, err)
	}
	for i, trust := range []names.BootTrust{old, current} {
		wrong := [][]byte{accepted, retired}[i]
		if h, err := trust.RenewLinkHead(wrong, slot, keys, before, epoch+60); err == nil || h != (names.LinkHead{}) {
			t.Fatal("wrong witnesses accepted", slot, first.Height)
		}
	}
	return second
}

func changeHeads(t *testing.T, dir string, r liveReport, m changeTelemetry, old names.BootTrust,
	local, policy []byte, boot []observation, at uint64) ([]names.LinkHead, names.BootTrust) {
	t.Helper()
	roster := checkEnrollment(t, [2]names.BootTrust{old, old}, m.Boot, boot, map[id]bool{{}: true})
	heads := make([]names.LinkHead, 3)
	for i, keys := range roster {
		raw := boot[8+i].raw
		h, err := old.NextLinkHead(raw, byte(i+1), keys, names.LinkHead{}, epoch)
		if err != nil || h.Keys != roster || h.Time != epoch || len(raw) != 939 || raw[190] != 7 ||
			(i != 0 && h != heads[0]) || !bytes.Equal(raw[383:], boot[8].raw[383:]) {
			t.Fatal("founding checkpoint", i+1, err)
		}
		heads[0] = h
	}

	current := old
	var cert []byte
	for j, slot := range []byte{3 - r.Source, r.Source, 4} {
		first, next := boot[7+slot].raw, boot[21+j].raw
		early, repeated := boot[12+j].raw, boot[18+j].raw
		envelope := boot[15+j].raw
		if len(envelope) != 14+766 || !bytes.Equal(envelope[:14], first[:14]) ||
			envelope[14+316] != 15 || envelope[14+573] != 14 || !bytes.Equal(early, repeated) {
			t.Fatal("certificate envelope or control replay", slot)
		}
		proof := envelope[14:]
		identities, err := names.RotateWitnesses(local, policy, first, next, proof, slot, at, true)
		if err != nil || identities[0] != heads[0].Identity || (j != 0 && !bytes.Equal(cert, proof)) {
			t.Fatal("handover authentication", slot, err)
		}
		if j == 0 {
			cert = proof
			for i := range current.Witnesses {
				current.Witnesses[i] = [32]byte(cert[148+32*i:])
			}
		}
		if _, err := current.NextLinkHead(first, slot, roster[slot-1], names.LinkHead{}, epoch); err == nil {
			t.Fatal("founding checkpoint accepted under incoming group", slot)
		}
		h := changePair(t, old, current, heads[0], early, next, slot, 0)
		if h.Identity != identities[1] || h.Time != at || (j != 0 && h != heads[1]) || !bytes.Equal(first[383:], next[383:]) {
			t.Fatal("different refresh or proof", slot)
		}
		heads[1] = h
		reject := func(pins, plan, candidate, approval []byte, now uint64, trusted bool) {
			t.Helper()
			if got, err := names.RotateWitnesses(pins, plan, first, candidate, approval, slot, now, trusted); err == nil || got != [2][32]byte{} {
				t.Fatal("invalid handover returned a checkpoint", slot)
			}
		}
		reject(local, policy, repeated, proof, at, true)
		reject(local, policy, next, proof, at-1, true)
		reject(local, policy, next, proof, at, false)
		bad := bytes.Clone(proof)
		bad[len(bad)-1] ^= 1
		reject(local, policy, next, bad, at, true)
		if j == 0 {
			for _, label := range localTrials {
				if label == filepath.Base(dir) {
					continue
				}
				other := filepath.Join(filepath.Dir(dir), label)
				foreign, pins := trialPins(t, other)
				plan, err := os.ReadFile(filepath.Join(other, "policy.bin"))
				if err != nil || foreign.Profile == old.Profile || len(plan) != 116 || bytes.Equal(policy, plan) {
					t.Fatal("foreign provisioning", label, err)
				}
				reject(pins, plan, next, proof, at, true)
				reject(local, plan, next, proof, at, true)
			}
		}
	}
	for j, slot := range []byte{4, 3 - r.Source, r.Source} {
		next := boot[27+j].raw
		h := changePair(t, old, current, heads[1], boot[24+j].raw, next, slot, r.Source)
		if (j != 0 && heads[2] != h) || !bytes.Equal(boot[8].raw[383:], next[383:]) {
			t.Fatal("different withdrawal or proof", slot)
		}
		heads[2] = h
	}
	labels := make([]string, len(heads))
	for i, index := range []int{8, 21, 27} {
		name := []string{"initial", "refresh", "withdrawal"}[i]
		checkChangeClaim(t, m.Trust[name], boot[index].raw, heads[i])
		labels[i] = hx(heads[i].Identity[:])
	}
	for _, slot := range []string{"1", "2", "3", "4"} {
		want := labels
		if slot == "3" {
			want = labels[:1]
		}
		if !slices.Equal(r.Actors[slot].Heads, want) {
			t.Fatal("reported checkpoint list", slot)
		}
	}
	return heads, current
}

func changeClock(t *testing.T, r liveReport, m changeTelemetry, boot []observation, heads []names.LinkHead) {
	t.Helper()
	cut := int64(heads[1].Time-epoch) * 1000000
	tick := func(i int) int64 { return int64(boot[i].us) - int64(r.Activation/1000) }
	sender := strconv.Itoa(int(r.Source))
	source, relay := m.Actors[sender], m.Actors["3"]
	refresh, withdraw := m.Times["refresh_us"], m.Times["withdraw_us"]
	ready := int64(r.Actors[sender].ReadyUS)
	active := m.Actors["4"].Rotation["activated"]
	if relay.Rotation != nil || relay.Stopped <= 0 || source.Resumed <= relay.Stopped ||
		source.Resumed-relay.Stopped > 2000000 || source.Resumed > m.Times["ack_us"] || m.Times["ack_us"] >= cut ||
		tick(12) < cut+350000-1 || tick(20) > refresh+1 || refresh < cut || refresh >= cut+2000000 ||
		tick(21) < refresh-1 || tick(23) < cut+1200000-1 || active < cut+1200000 || active > ready ||
		ready > cut+3000000 || source.Complete < ready || source.Complete > tick(24)+1 || withdraw < tick(26)-1 ||
		withdraw > tick(27)+1 || withdraw >= 60000000 {
		t.Fatal("handover schedule")
	}
	at := int64(heads[2].Time - epoch)
	if at > withdraw/1000000 || at < withdraw/1000000-1 {
		t.Fatal("withdrawal time")
	}
	for i, slot := range []byte{3 - r.Source, r.Source, 4} {
		log := m.Actors[strconv.Itoa(int(slot))].Rotation
		if len(log) != 6 || log["closed"] < cut || log["closed"] > cut+350000 ||
			log["retired"] > refresh || log["activated"] < refresh || log["activated"] > cut+3000000 ||
			log["activated"] > active || log["obsolete"] < source.Complete || log["obsolete"] > withdraw {
			t.Fatal("handover milestones", slot)
		}
		// The issuer waits for each response before sending again. A
		// receiver may observe the current packet before its tap does.
		indices := []int{12 + i, 15 + i, 18 + i, 21 + i, 24 + (i+1)%3}
		prev := log["closed"]
		for k, key := range []string{"unproved", "buffered", "retired", "activated", "obsolete"} {
			j, v := indices[k], log[key]
			if v < prev || v < tick(j-1)-1 || v > tick(j+1)+1 || v < tick(j)-350001 || v > tick(j)+350001 {
				t.Fatal("signal outside issuer interval", slot, key)
			}
			prev = v
		}
	}
}

// livePhase has already matched each signed HELLO to its one challenge.
// Use the challenge sender to identify the far end of a broadcast link.
func changeCounters(t *testing.T, r liveReport, m changeTelemetry, data []observation) {
	t.Helper()
	answers := map[id]int{}
	for _, o := range data {
		if o.raw[20] == 2 {
			answers[id(o.raw[14+44+80:])] = int(o.raw[11])
		}
	}
	counts := map[string][]int{}
	row := func(a, b int) []int {
		key := device(a, b)
		if counts[key] == nil {
			counts[key] = make([]int, 6)
		}
		return counts[key]
	}
	octets := 0
	for _, o := range data {
		a, b := int(o.raw[11]), int(o.raw[5])
		if o.raw[20] == 1 {
			b = answers[id(o.raw[14+44+40:])]
		}
		out, in := row(a, b), row(b, a)
		out[0]++
		out[1] += len(o.raw)
		in[2]++
		in[3] += len(o.raw)
		octets += len(o.raw)
	}
	if octets != r.Octets || len(counts) != 8 || !reflect.DeepEqual(counts, m.Deltas) {
		t.Fatal("data counters")
	}
}

func replayChange(t *testing.T, dir string) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "report.json"))
	var r liveReport
	var m changeTelemetry
	if err != nil || len(body) > 65536 || json.Unmarshal(body, &r) != nil || json.Unmarshal(body, &m) != nil ||
		r.Schedule != "STACK-011" || len(r.Boot.Pins) != 4 || len(r.Trust.Witnesses) != 4 || len(m.Trust) != 4 || len(r.Actors) != 4 ||
		m.Binary != "e618fdd1425d8c9ecb70e0e992d4af38a0ff1e82bb98e88ceda7f61df76eb4d0" || !m.Removed || m.Operators == nil || *m.Operators || m.Finality == nil || *m.Finality {
		t.Fatal("trial report", err)
	}
	old, local := checkedLocal(t, dir, r)
	number, registry := sha256.Sum256([]byte("STACK-010 network")), sha256.Sum256([]byte("STACK-010 registry"))
	if !bytes.Equal(local[4:36], number[:]) || !bytes.Equal(old.Registry[:], registry[:20]) {
		t.Fatal("network or registry label")
	}
	at := epoch + 9
	if r.Size == 1000000 {
		at = epoch + 25
	}
	policy, err := os.ReadFile(filepath.Join(dir, "policy.bin"))
	digest := sha256.Sum256(policy)
	if err != nil || len(policy) != 116 || hx(digest[:]) != m.PolicyHash || binary.BigEndian.Uint64(policy[76:]) != at {
		t.Fatal("local handover policy", err)
	}
	boot := readObservations(t, filepath.Join(dir, "boot.pcap"), r.Boot.Hash, 30)
	heads, current := changeHeads(t, dir, r, m, old, local, policy, boot, at)
	changeClock(t, r, m, boot, heads)
	r.expected = localStream(t, r, heads)
	count, split := timedCounts(t, r)
	chunks := (r.Size + 127) / 128
	src, dst := strconv.Itoa(int(r.Source)), strconv.Itoa(3-int(r.Source))
	if m.Frames != count || m.Loss != chunks/2+1 || m.Actors["3"].LostData != 4 || m.Actors["3"].LostReceipts != 4 ||
		m.Actors[src].Prefix != r.Size || m.Actors[dst].Prefix != r.Size ||
		!maps.Equal(r.Actors[src].Counts, map[string]int{"RECEIPT": chunks}) ||
		!maps.Equal(r.Actors[dst].Counts, map[string]int{"NEW": chunks, "DUPLICATE": 4}) ||
		!maps.Equal(r.Actors["3"].Counts, map[string]int{"FORWARD": 2*(chunks/2) + 12}) ||
		!maps.Equal(r.Actors["4"].Counts, map[string]int{"FORWARD": 2 * (chunks - chunks/2)}) {
		t.Fatal("delivery accounting")
	}
	if r.Size == 1000000 {
		base := os.Getenv("IPVX_CHANGE_CAPTURES")
		if base == "" {
			t.Log("issuer and signed endpoint reports only")
			return
		}
		dir = filepath.Join(base, filepath.Base(dir))
	}
	data := readObservations(t, filepath.Join(dir, "transfer.pcap"), r.Hash, count)
	origin := r.Activation / 1000
	if data[0].us < boot[11].us || data[19].us > origin || data[20].us < origin ||
		data[split-1].us > origin+(at-epoch)*1000000+1 || data[split-1].us > origin+uint64(m.Times["ack_us"])+350001 ||
		data[split].us < boot[23].us || data[split].us+1 < origin+uint64(m.Actors["4"].Rotation["activated"]) ||
		data[count-1].us > boot[24].us {
		t.Fatal("data during handover or out of phase")
	}
	verifyTimers(t, r, data, split)
	seen := map[id]bool{}
	livePhase(t, r, old, heads, 0, data[:split], seen)
	livePhase(t, r, current, heads, 1, data[split:], seen)
	changeCounters(t, r, m, data)
}

func TestEthernetChangeReplay(t *testing.T) {
	root := filepath.Join("..", "..", "stack-011", "evidence")
	dirs, err := os.ReadDir(root)
	if err != nil || len(dirs) != len(localTrials) {
		t.Fatal("handover evidence matrix", err)
	}
	for _, label := range localTrials {
		t.Run(label, func(t *testing.T) { replayChange(t, filepath.Join(root, label)) })
	}
}
