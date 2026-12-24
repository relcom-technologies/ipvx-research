// The rotate subcommand accepts local settings and two untrusted
// snapshots as separate arguments. The trusted test time is synthetic.
package main

import (
	"fmt"
	"strconv"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

func rotation(args []string) bool {
	if len(args) != 8 || args[7] != "--trusted-test-clock" {
		return false
	}
	slot, e1 := strconv.ParseUint(args[5], 10, 8)
	now, e2 := strconv.ParseUint(args[6], 10, 64)
	if e1 != nil || e2 != nil {
		return false
	}
	var fields [5][]byte
	for j, size := range []int64{312, 116, 1003, 1003, 830} {
		raw, ok := read(args[j], size)
		if !ok {
			return false
		}
		fields[j] = raw
	}
	out, err := names.RotateWitnesses(fields[0], fields[1], fields[2], fields[3], fields[4], byte(slot), now, true)
	if err != nil {
		return false
	}
	fmt.Printf("{\"final\": \"%x\", \"initial\": \"%x\"}\n", out[1], out[0])
	return true
}
