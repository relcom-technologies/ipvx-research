package main

import (
	"bytes"
	"io"
	"testing"
)

func TestDeviceTask(t *testing.T) {
	id := bytes.Repeat([]byte{23}, 32)
	build := func(steps ...[35]byte) []byte {
		raw := bytes.Clone(id)
		for _, step := range steps {
			raw = append(raw, step[:]...)
		}
		return raw
	}
	reset, start := [35]byte{0, 2}, [35]byte{1, 1, 2, 34: 7}
	for _, bad := range [][]byte{nil, id, build(start), build([35]byte{0, 5}),
		build(reset, [35]byte{4}), build(reset, start)[:101]} {
		if err := answer(bytes.NewReader(bad), io.Discard); err == nil {
			t.Fatalf("accepted malformed task of length %d", len(bad))
		}
	}
	task := build(reset, start, [35]byte{3, 1, 2}, [35]byte{2, 2, 2}, [35]byte{3, 1, 2, 34: 7})
	var got bytes.Buffer
	if err := answer(bytes.NewReader(task), &got); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(id)
	for index, ok := range []byte{1, 1, 0, 0, 1} {
		var row [133]byte
		row[0] = ok
		if index >= 1 && index <= 3 {
			row[34], row[66] = 2, 7
		}
		want = append(want, row[:]...)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("wrong decisions or post-operation slot bytes")
	}
}
