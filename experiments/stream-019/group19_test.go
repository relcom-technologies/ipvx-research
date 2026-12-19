package main

import (
	"os"
	"testing"
)

func TestBoundary19(t *testing.T) {
	for _, s := range []byte{1, 2} {
		for _, w := range []uint64{1, 16, 32} {
			for _, n := range []uint64{1, Chunk, Chunk + 1, batch19, batch19 + 1, 40961} {
				for _, m := range []string{"control", "ack"} {
					dir := t.TempDir()
					r, err := (spec19{s, w, 1000, n, m}).run(dir)
					if err != nil || r.Result != "complete" || r.Confirmed != n || r.Stored != n || r.Digest == "" {
						t.Fatalf("%+v %v", r, err)
					}
					if n == 40961 && r.Digest != "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e" {
						t.Fatal("wrong application digest")
					}
					if m == "ack" && (r.Switches != 1 || r.Duplicate != 1+(n-1)%batch19 || r.Replies != r.Accepted+1) {
						t.Fatalf("bad recovery %+v", r)
					}
					if entries, e := os.ReadDir(dir); e != nil || len(entries) != 0 {
						t.Fatal("destination retained")
					}
				}
			}
		}
	}
}
func TestHeld19(t *testing.T) {
	for _, m := range []string{"revoked", "unavailable", "loss"} {
		r, e := (spec19{2, 32, 25000, small19, m}).run(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		if r.Peak != 327680 || r.Cut != 327680 || r.Discarded != 249 {
			t.Fatal(r)
		}
		switch m {
		case "loss":
			if r.Result != "complete" || r.Duplicate != 8960 || r.Switches != 1 {
				t.Fatal(r)
			}
		default:
			if r.Result != m || r.Digest != "" || r.Switches != 0 || r.Confirmed != r.Cut || r.Stored != r.Cut+8960 || r.Sent != r.Delivered+249 {
				t.Fatal(r)
			}
		}
	}
}
func TestGuard19(t *testing.T) {
	for _, d := range []uint64{0, 1} {
		c := spec19{1, 1, 1000, 1, "control"}
		p, e := pathFor19(c, 3)
		if e != nil {
			t.Fatal(e)
		}
		tr := trial19{outcome19: outcome19{spec19: c, Scheduled: guard19 - c.Wait - cost19(0, 1, 1) + d}, active: p}
		if e = tr.group(); e != nil || tr.Result != "guard" || tr.Sent != 0 || tr.Groups != 0 {
			t.Fatal(tr.outcome19, e)
		}
	}
}
func TestFailoverBudget19(t *testing.T) {
	// A loss has already consumed the group. The timeout must fit before
	// the alternate can replace the original path, including at equality.
	for _, until := range []uint64{guard19 - timeout19 - 1, guard19 - timeout19, guard19 - timeout19 + 1} {
		c := spec19{1, 32, 25000, small19, "loss"}
		first, err := pathFor19(c, 3)
		if err != nil {
			t.Fatal(err)
		}
		other, err := pathFor19(c, 4)
		if err != nil {
			t.Fatal(err)
		}
		tr := trial19{outcome19: outcome19{spec19: c, Confirmed: batch19}, active: first, standby: other}
		if err := tr.tick(until - c.Wait); err != nil {
			t.Fatal(err)
		}
		if err := first.transit.stage([]byte("held")); err != nil {
			t.Fatal(err)
		}
		if err := tr.change(until); err != nil {
			t.Fatal(err)
		}
		if until+timeout19 >= guard19 {
			if tr.Result != "guard" || tr.active != first || tr.standby != other || tr.Switches != 0 || tr.Scheduled != until || other.base != 0 {
				t.Fatal("selected alternate without time for timeout", tr.outcome19)
			}
		} else if tr.Result != "" || tr.active != other || tr.standby != nil || tr.Switches != 1 || tr.Scheduled != until+timeout19 || other.base != batch19 {
			t.Fatal("did not resume at the confirmed offset", tr.outcome19)
		}
	}
}

func TestBadSpec19(t *testing.T) {
	for _, c := range []spec19{{3, 1, 1000, 1, "control"}, {1, 0, 1000, 1, "control"}, {1, 33, 1000, 1, "control"}, {1, 1, 1, 1, "control"}, {1, 1, 1000, 0, "control"}, {1, 1, 1000, wireLimit + 1, "control"}, {1, 1, 1000, 1, "unknown"}} {
		if _, e := c.run(t.TempDir()); e == nil {
			t.Fatal(c)
		}
	}
}
