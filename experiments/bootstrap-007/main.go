// Command founding assembles a two-height synthetic registry without an online service.
package main

import (
	"fmt"
	"io"
	"os"
)

func command(args []string, input []byte) ([]byte, error) {
	if len(args) == 0 {
		return nil, rejected
	}
	switch args[0] {
	case "init", "bind", "enroll", "attest":
		return privateCommand(args, input)
	case "roster":
		if len(args) == 3 {
			return pinnedRoster(args[1], args[2], input)
		}
	case "questions":
		if len(args) == 1 {
			return questions(input)
		}
	case "check", "assemble":
		if len(args) < 2 || (args[1] != "1" && args[1] != "2") || len(input) < 312 {
			return nil, rejected
		}
		source := args[1][0] - '0'
		if args[0] == "assemble" && len(args) == 2 && len(input) >= 1488 {
			return assemble(input[:312], input[312:1488], input[1488:], source)
		}
		if args[0] == "check" && len(args) == 3 {
			return inspect(input[:312], input[312:], source, args[2])
		}
	}
	return nil, rejected
}

func execute(args []string, r io.Reader, w io.Writer) error {
	const limit = 312 + 22974
	input, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(input) > limit {
		return rejected
	}
	answer, err := command(args, input)
	if err != nil {
		return err
	}
	if len(answer) > 0 {
		if n, err := w.Write(answer); err != nil || n != len(answer) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func main() {
	if execute(os.Args[1:], os.Stdin, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "REJECT")
		os.Exit(1)
	}
}
