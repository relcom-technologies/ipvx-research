//go:build stacklab

package main

import (
	"strconv"
	"testing"
)

func TestEthernetTimedReplay(t *testing.T) {
	reviewMatrix(t, "STACK-009", "IPVX_TIMED_CAPTURES")
}

func timedSchedule(schedule string) bool {
	return schedule == "STACK-009" || schedule == "STACK-010" || schedule == "STACK-011"
}

func timedCounts(t *testing.T, r liveReport) (int, int) {
	t.Helper()
	actor := r.Actors[strconv.Itoa(int(r.Source))]
	if r.Early || (r.Source != 1 && r.Source != 2) || len(actor.Idle) != 2 || len(actor.Rounds) < 6 || len(actor.Rounds) > 40 {
		t.Fatal("timed report scope")
	}
	k := (r.Size + 127) / 128 / 2
	count, split := 307, 68+4*k
	if r.Size == 1000000 {
		count = 31299
	}
	for _, row := range actor.Rounds {
		if len(row) != 4 || row[0] < 1 || row[0] > 2 || row[2] < 0 || row[3] < row[2] || row[3] >= 60000 {
			t.Fatal("timer row")
		}
		if row[0] == 1 {
			count += 8
			split += 8
		} else {
			count += 4
		}
	}
	return count, split
}

// Parse only the source lane here. livePhase independently verifies the
// complete signed exchange on every directed lane, including the return.
func verifyTimers(t *testing.T, r liveReport, data []observation, split int) {
	t.Helper()
	actor := r.Actors[strconv.Itoa(int(r.Source))]
	k := (r.Size + 127) / 128 / 2
	if actor.TimerOrigin < 0 || actor.TimerOrigin >= 60000 || actor.ReadyUS < actor.TimerOrigin*1000 || actor.ReadyUS >= actor.TimerOrigin*1000+350000 {
		t.Fatal("timer origin")
	}
	index := 0
	for phase, segment := range [][]observation{data[20:split], data[split : len(data)-1]} {
		via, at, deadline, pause := byte(3), 0, 1500, k-24
		if phase == 1 {
			via, at, deadline, pause = 4, k+8, actor.TimerOrigin+1500, k+16
		}
		idle := actor.Idle[phase]
		if len(idle) != 4 || idle[0] != phase+1 || idle[1] != pause || idle[2] < 0 || idle[3] >= 60000 || idle[3]-idle[2] < 5400 || idle[3]-idle[2] > 5750 {
			t.Fatal("pause")
		}
		held := 0
		var left, right uint64
		setup := phase == 1
		for _, o := range segment {
			if o.raw[11] != r.Source || o.raw[5] != via {
				continue
			}
			switch o.raw[20] {
			case 5:
				if at == pause-1 {
					left = o.us
				}
				if at == pause {
					right = o.us
				}
				at++
			case 4:
				if setup {
					setup = false
					continue
				}
				if index >= len(actor.Rounds) {
					t.Fatal("unexpected timed round")
				}
				row := actor.Rounds[index]
				index++
				if row[0] != phase+1 || row[1] != at || row[2] < deadline || row[3] > deadline+350 {
					t.Fatal("renewal at wrong position or time")
				}
				origin := r.Activation / 1000
				if o.us+1 < origin+uint64(row[2])*1000 || o.us > origin+uint64(row[3]+350)*1000 {
					t.Fatal("timer and tap disagree")
				}
				if at == pause && row[2] >= idle[2] && row[3] <= idle[3] {
					held++
				}
				deadline = row[3] + 1500
			}
		}
		if left == 0 || right < left+5000000 || held < 3 || setup {
			t.Fatal("missing idle renewal")
		}
	}
	if index != len(actor.Rounds) {
		t.Fatal("missing captured route")
	}
}
