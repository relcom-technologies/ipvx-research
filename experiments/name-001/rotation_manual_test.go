package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var manualDir = flag.String("manual-dir", "../interop-006", "directory containing cases.json and oracle.json")

func TestTerminalAndTextRules(t *testing.T) {
	raw, err := os.ReadFile("../interop-004/cases.json")
	var req struct{ Cases []portHistory }
	if err != nil || json.Unmarshal(raw, &req) != nil || len(req.Cases) != 40 {
		t.Fatal("INTEROP-004 cases", err)
	}
	h := req.Cases[6]
	p, s, ok := prepareHistory(h)
	if !ok {
		t.Fatal("commissioning")
	}
	step := h.Events[0]
	reject := historyDecision{Code: "REJECT"}
	for i, valid := range []string{step.Successor, step.Proof} {
		for _, invalid := range []string{"0", " " + valid, strings.ToUpper(valid)} {
			event := step
			event.Now += 8
			if i == 0 {
				event.Successor = invalid
			} else {
				event.Proof = invalid
			}
			if got := p.step(&s, event); got != reject || s.Floor != h.Commissioned || len(s.Approval) != 0 {
				t.Fatalf("malformed text changed state: %s", got.Code)
			}
		}
	}
	for i, code := range []string{"ACTIVE", "ACTIVE", "CONFLICT", "REJECT"} {
		if got := p.step(&s, h.Events[i]); got.Code != code {
			t.Fatalf("step %d: %s", i+1, got.Code)
		}
	}
	if len(s.Conflict) == 0 || s.Floor != h.Events[2].Now {
		t.Fatal("terminal conflict allowed clock advance or further use")
	}
}

func TestManualPort(t *testing.T) {
	read := func(name string, dst any) [32]byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(*manualDir, name))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(dst); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if decoder.Decode(new(any)) != io.EOF {
			t.Fatalf("%s: trailing data", name)
		}
		return sha256.Sum256(raw)
	}

	var request struct{ Cases []portHistory }
	digest := read("cases.json", &request)
	if len(request.Cases) == 0 {
		t.Fatal("empty history matrix")
	}
	got := make([]historyAnswer, len(request.Cases))
	steps, invalid := 0, 0
	for i, c := range request.Cases {
		if c.ID != i+1 || len(c.Events) == 0 {
			t.Fatalf("entry %d: unexpected ID %d or empty history", i+1, c.ID)
		}
		steps += len(c.Events)
		if _, _, ok := prepareHistory(c); ok {
			// INTEROP-004 restores only the serialized commit on restart.
			got[i] = runPortHistory(t, c)
			continue
		}
		// Failed commissioning leaves no snapshot to restore.
		invalid++
		got[i] = historyAnswer{ID: c.ID, Steps: make([]historyDecision, len(c.Events))}
		for j := range got[i].Steps {
			got[i].Steps[j] = historyDecision{Code: "REJECT"}
		}
	}

	// Read expected answers only after completing all histories. An empty
	// head is a required string, so reject both null and omitted fields.
	var oracle struct {
		Request string `json:"request_sha256"`
		Answers []struct {
			ID    int
			Steps []map[string]*string
		}
	}
	read("oracle.json", &oracle)
	if oracle.Request != hex.EncodeToString(digest[:]) || len(oracle.Answers) != len(got) {
		t.Fatal("wrong request digest or answer count")
	}
	for i, answer := range got {
		want := oracle.Answers[i]
		if want.ID != answer.ID || len(want.Steps) != len(answer.Steps) {
			t.Fatalf("case %d: wrong answer ID or step count", answer.ID)
		}
		for j, actual := range answer.Steps {
			fields := want.Steps[j]
			if len(fields) != 2 || fields["code"] == nil || fields["head"] == nil {
				t.Fatalf("case %d step %d: invalid decision fields", answer.ID, j+1)
			}
			expected := historyDecision{Code: *fields["code"], Head: *fields["head"]}
			if actual != expected {
				t.Fatalf("case %d step %d: got %+v, want %+v", answer.ID, j+1, actual, expected)
			}
		}
	}
	t.Logf("%d histories, %d steps, %d failed commissions", len(got), steps, invalid)
}
