// Command answer reads a ROUTE-009 device task from stdin and writes a
// binary response. The caller checks the public exercise inventory first.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/relcom-technologies/ipvx-research/experiments/interop-001/goreceiver/routeattempt"
)

func answer(src io.Reader, dst io.Writer) error {
	in, out := bufio.NewReader(src), bufio.NewWriter(dst)
	var header [32]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		return err
	}
	if _, err := out.Write(header[:]); err != nil {
		return err
	}
	var ports [4]routeattempt.Slot
	var count byte
	for {
		var row [35]byte
		_, err := io.ReadFull(in, row[:])
		if err == io.EOF && count != 0 {
			return out.Flush()
		}
		if err != nil {
			return err
		}
		op, port, reply := row[0], row[1], row[2]
		binding := [32]byte(row[3:])
		ok := false
		switch {
		case op == 0:
			if port == 0 || int(port) > len(ports) || reply != 0 || binding != ([32]byte{}) {
				return errors.New("invalid reset")
			}
			clear(ports[:])
			count, ok = port, true
		case count == 0 || op > 3:
			return errors.New("invalid operation or missing reset")
		case port < count:
			switch op {
			case 1:
				ok = ports[port].Start(reply, binding)
			case 2:
				ok = ports[port].Matches(reply, binding)
			case 3:
				ok = ports[port].Complete(reply, binding)
			}
		}
		var response [133]byte
		if ok {
			response[0] = 1
		}
		for i := range ports {
			copy(response[1+33*i:], ports[i][:])
		}
		if _, err := out.Write(response[:]); err != nil {
			return err
		}
	}
}

func main() {
	if err := answer(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
