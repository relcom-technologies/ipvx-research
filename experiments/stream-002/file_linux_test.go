package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Exercise the real config decoder and role checks without opening ports.
func TestFileWorkerConfig(t *testing.T) {
	const seed = "000102030405060708090a0b0c0d0e0f"
	type fields map[string]any
	for _, test := range []struct {
		name         string
		node, source int
		extra        fields
		valid        bool
	}{
		{"sender", 1, 1, fields{"Hash": shortFileHash, "Seed": seed}, true},
		{"wrong-digest", 1, 1, fields{"Hash": strings.Repeat("00", 32), "Seed": seed}, false},
		{"missing-seed", 1, 1, fields{"Hash": shortFileHash}, false},
		{"uppercase", 1, 1, fields{"Hash": shortFileHash, "Seed": strings.ToUpper(seed)}, false},
		{"receiver", 1, 2, fields{"Hash": strings.Repeat("00", 32)}, true},
		{"receiver-seed", 1, 2, fields{"Hash": shortFileHash, "Seed": nil}, false},
		{"receiver-fault", 1, 2, fields{"Hash": shortFileHash, "Fault": "final"}, false},
		{"receiver-missing-hash", 1, 2, fields{}, false},
		{"final", 7, 1, fields{"Fault": "final"}, true},
		{"prefix7", 7, 2, fields{"Fault": "prefix7"}, true},
		{"wrong-fault", 7, 1, fields{"Fault": "ack"}, false},
		{"missing-fault", 7, 1, fields{}, false},
		{"transit", 3, 1, fields{}, true},
		{"transit-seed", 3, 1, fields{"Seed": seed}, false},
		{"transit-hash", 3, 1, fields{"Hash": ""}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := test.extra
			cfg["Profile"], cfg["Total"] = "STREAM-007", 40961
			cfg["Node"], cfg["Source"] = test.node, test.source
			input, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			a := new(actor)
			if err := json.Unmarshal(input, &a.config); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if failure := recover(); (failure == nil) != test.valid {
					t.Fatalf("unexpected worker decision: %v", failure)
				}
			}()
			a.setupObject()
			if a.Node == a.Source {
				a.verifySource()
			}
			if !a.canResume() || (a.log.Digest != "") != (a.Node == a.Source) {
				t.Fatal("missing recovery or unexpected source digest")
			}
		})
	}
}
