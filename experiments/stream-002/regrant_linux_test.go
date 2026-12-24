package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"testing"
)

func requirePolicyStop(t *testing.T, run func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("invalid transition did not stop the worker")
		}
	}()
	run()
}

func TestRevisionFileConfig(t *testing.T) {
	const seed = "000102030405060708090a0b0c0d0e0f"
	type fields map[string]any
	for _, test := range []struct {
		node, source int
		cfg          fields
		valid        bool
	}{
		{1, 1, fields{"Hash": shortFileHash, "Seed": seed}, true},
		{1, 1, fields{"Hash": shortFileHash}, false},
		{1, 1, fields{"Hash": shortFileHash, "Seed": seed[:30] + "ff"}, false},
		{1, 2, fields{"Hash": shortFileHash}, true},
		{1, 2, fields{"Hash": shortFileHash, "Seed": nil}, false},
		{1, 2, fields{}, false},
		{7, 1, fields{}, true},
		{7, 1, fields{"Fault": "prefix7"}, false},
		{7, 1, fields{"Fault": nil}, false},
		{27, 2, fields{"Hash": shortFileHash}, false},
		{27, 2, fields{"Seed": seed}, false},
	} {
		cfg := test.cfg
		cfg["Profile"], cfg["Total"] = "STREAM-010", 40961
		cfg["Node"], cfg["Source"] = test.node, test.source
		input, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		a := new(actor)
		if err := json.Unmarshal(input, &a.config); err != nil {
			t.Fatal(err)
		}
		setup := func() {
			a.setupObject()
			if a.Node == a.Source {
				a.verifySource()
			}
		}
		if !test.valid {
			requirePolicyStop(t, setup)
			continue
		}
		setup()
		if a.canResume() || !a.fileObject() {
			t.Fatal("wrong file or retry profile")
		}
	}
}

func TestRevisionWorker(t *testing.T) {
	for _, mode := range []string{"keep", "data", "ack"} {
		t.Run(mode, func(t *testing.T) {
			gate, records := noticeTest(t, 1)
			_, err := gate.Install(records["base"])
			if err != nil {
				t.Fatal(err)
			}
			w := &policyWorker{actor: new(actor), gate: gate, initial: records["base"]}
			w.Profile, w.Node, w.Source, w.Origin = "STREAM-010", 1, 1, mono()
			w.log.Events = make(map[string]uint64)
			w.links = [2]*lane{{ID: 0}, {ID: 1}}
			w.Lanes = w.links[:]
			w.execute(policyStep{Op: "start", Until: 3_000_000})
			for _, l := range w.Lanes {
				if !w.permitted(l) {
					t.Fatal("missing initial grant")
				}
			}
			stale := policyStep{Op: "stale"}
			grant := policyStep{Op: "regrant", Until: 4_000_000, Revision: 2}
			probe := policyStep{Op: "probe"}
			reject := func(step policyStep) {
				t.Helper()
				requirePolicyStop(t, func() { w.execute(step) })
			}
			reject(stale)
			reject(grant)
			if w.install(records[mode]) != mode {
				t.Fatal("wrong signed mode")
			}
			w.seen[0] = true
			reject(stale)
			w.seen[1] = true
			reject(grant)
			if w.execute(stale) != "stale" {
				t.Fatal("missing stale decision")
			}
			reject(stale)
			for _, l := range w.Lanes {
				if w.execute(policyStep{Op: "send", Lane: l.ID}) != "denied" {
					t.Fatal("old grant used for a fresh send")
				}
			}
			if mode != "keep" {
				reject(grant)
				if w.execute(probe) != "denied" {
					t.Fatal("revoked grant accepted")
				}
				return
			}
			reject(probe)
			reject(policyStep{Op: "regrant", Revision: 1, Until: grant.Until})
			reject(policyStep{Op: "regrant", Revision: 2, Until: 3_000_000})
			reject(policyStep{Op: "regrant", Revision: 2, Until: 9_000_000})
			if w.execute(grant) != "ok" || w.execute(probe) != "allowed" {
				t.Fatal("missing renewed permission")
			}
			grant.Until++
			reject(grant)
			reject(stale)
			for _, l := range w.Lanes {
				if !w.permitted(l) || l.until.Load() != 4_000_000 {
					t.Fatal("incorrect local extension")
				}
			}
		})
	}
}

func TestRevisionCannotReviveGrant(t *testing.T) {
	gate, records := noticeTest(t, 2)
	for _, mode := range []string{"base", "keep"} {
		if _, err := gate.Install(records[mode]); err != nil {
			t.Fatal(err)
		}
	}
	w := &policyWorker{actor: new(actor), gate: gate, seen: [2]bool{true, true},
		grantRevision: [2]uint64{1, 1}, staleChecked: true}
	w.Profile, w.Origin = "STREAM-010", mono()-2_000_000
	w.Lanes = []*lane{{ID: 0}, {ID: 1}}
	w.Lanes[0].until.Store(3_000_000)
	w.Lanes[1].until.Store(1_000_000)
	requirePolicyStop(t, func() {
		w.execute(policyStep{Op: "regrant", Revision: 2, Until: 5_000_000})
	})
	if w.Lanes[0].until.Load() != 3_000_000 || w.grantRevision[0] != 1 {
		t.Fatal("partial regrant")
	}
}

// A local pipe records every submission, including the notice which may
// advance the outgoing sequence while the relay holds a DATA frame.
func TestRevisionQueue(t *testing.T) {
	for _, mode := range []string{"keep", "data", "ack"} {
		t.Run(mode, func(t *testing.T) {
			r, out, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer out.Close()
			gate, records := noticeTest(t, 1)
			_, err = gate.Install(records["base"])
			if err != nil {
				t.Fatal(err)
			}
			w := &policyWorker{actor: new(actor), gate: gate, initial: records["base"]}
			w.Profile, w.Node, w.Source, w.Origin = "STREAM-010", 27, 1, mono()
			w.log.Events = make(map[string]uint64)
			l := &lane{ID: 1, ctx: wireTestKey(1)}
			w.Lanes, w.links[1] = []*lane{l}, l
			w.execute(policyStep{Op: "start", Until: 3_000_000})
			w.egress = &Port{index: 1, FD: int(out.Fd()), out: Link{27, 33, wireTestKey(3)}}
			w.egress.sent.h = sha256.New()
			frame, err := Seal(wireTestCipher(t, 1), Link{24, 27, wireTestKey(2)},
				Record{Kind: 1, Hop: 2, Count: 8, Context: l.ctx, First: 20480, Offset: 20480, Seq: 9},
				make([]byte, Chunk), 40961)
			if err != nil {
				t.Fatal(err)
			}
			w.held = [][]byte{frame}
			w.install(records[mode])
			w.seen[l.ID] = true
			w.announce(l, w.egress)
			w.execute(policyStep{Op: "stale"})
			expected := bytes.Clone(frame)
			if err := Forward(expected, w.egress.out, 2); err != nil {
				t.Fatal(err)
			}
			requirePolicyStop(t, func() { w.bulkWrite(l, w.egress, expected) })
			want, err := NoticeFrame(w.egress.out, records[mode])
			if err != nil {
				t.Fatal(err)
			}
			status := "denied"
			if mode == "keep" {
				w.execute(policyStep{Op: "regrant", Revision: 2, Until: 4_000_000})
				want, status = append(want, expected...), "ok"
			}
			if w.execute(policyStep{Op: "release"}) != status || len(w.held) != 0 {
				t.Fatal("wrong queue decision")
			}
			if err := out.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, want) {
				t.Fatal("unexpected frames on relay egress")
			}
		})
	}
}
