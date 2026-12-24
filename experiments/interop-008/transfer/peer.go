// Local application adapter built with the original Go file sink and receiver.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

var (
	order   = binary.BigEndian
	invalid = errors.New("invalid local transfer")
)

func write(b []byte) error {
	_, err := os.Stdout.Write(b)
	return err
}

func read(b []byte) error {
	_, err := io.ReadFull(os.Stdin, b)
	return err
}

func send(size, value string) error {
	total, err := strconv.ParseUint(size, 10, 32)
	if err != nil || total == 0 || total > objectLimit {
		return invalid
	}
	seed, err := hex.DecodeString(value)
	if err != nil || len(seed) != 16 {
		return invalid
	}
	group := func(first uint64) []byte {
		return sha3.SumSHAKE256(order.AppendUint32(seed, uint32(first)), int(min(receiveBatch, total-first)))
	}
	digest := sha256.New()
	for first := uint64(0); first < total; first += receiveBatch {
		digest.Write(group(first))
	}
	if err := write(digest.Sum(order.AppendUint32(nil, uint32(total)))); err != nil {
		return err
	}
	lane := byte(0)
	for first := uint64(0); first < total; first += receiveBatch {
		data := group(first)
		end := first + uint64(len(data))
		for {
			head := order.AppendUint32([]byte{lane}, uint32(first))
			packet := append(order.AppendUint16(head, uint16(len(data))), data...)
			if err := write(packet); err != nil {
				return err
			}
			var reply [37]byte
			if err := read(reply[:1]); err != nil {
				return err
			}
			if reply[0] == 0 && lane == 0 {
				lane = 1
				continue
			}
			if reply[0] != 1 || read(reply[1:5]) != nil || uint64(order.Uint32(reply[1:5])) != end {
				return invalid
			}
			if end == total && (read(reply[5:]) != nil || !bytes.Equal(reply[5:], digest.Sum(nil))) {
				return invalid
			}
			break
		}
	}
	return nil
}

func receive(path string) (err error) {
	var open [36]byte
	if err = read(open[:]); err != nil {
		return err
	}
	total := uint64(order.Uint32(open[:4]))
	sink, err := NewSink(path, total, [32]byte(open[4:]))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, sink.Close()) }()
	rx := NewReceiver(sink)
	var sequence [2]uint64
	var data [receiveBatch]byte
	for {
		var head [7]byte
		if err := read(head[:]); err != nil {
			if err == io.EOF && sink.sealed && rx.cursor == total {
				return nil
			}
			return err
		}
		lane := head[0]
		first := uint64(order.Uint32(head[1:5]))
		length := uint64(order.Uint16(head[5:]))
		if lane > 1 || first >= total || length == 0 || length > min(receiveBatch, total-first) {
			return invalid
		}
		if err := read(data[:length]); err != nil {
			return err
		}
		var ready bool
		var duplicates byte
		for i := uint64(0); i < length; i += Chunk {
			sequence[lane]++
			record := Record{Kind: 1, First: first, Offset: first + i, Seq: sequence[lane],
				Count: uint16(min(8, (total-first+Chunk-1)/Chunk)), Context: [32]byte{lane + 1}}
			var duplicate bool
			ready, duplicate, err = rx.Accept(int(lane), record, data[i:min(i+Chunk, length)])
			if err != nil {
				return err
			}
			if duplicate {
				duplicates++
			}
		}
		reply := order.AppendUint32([]byte{0}, uint32(rx.cursor))
		reply = append(order.AppendUint32(reply, uint32(sink.Next())), duplicates)
		if ready {
			reply[0] = 1
			if sink.Next() == total {
				digest, err := sink.Finish()
				if err != nil {
					return err
				}
				reply = append(reply, digest[:]...)
			}
		}
		if err := write(reply); err != nil {
			return err
		}
	}
}

func run() error {
	args := os.Args[1:]
	if len(args) == 3 && args[0] == "send" {
		return send(args[1], args[2])
	}
	if len(args) == 2 && args[0] == "receive" {
		return receive(args[1])
	}
	return invalid
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
