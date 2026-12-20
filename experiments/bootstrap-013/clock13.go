// BOOTSTRAP-013 offline assessment of a single signed time round.
// The caller supplies commissioning pins, the outstanding request and
// trustworthy local timing inputs. This tool neither reads nor sets a clock.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"os"
)

const (
	timeDomain   = "IPvX/BOOTSTRAP-013/time\x00"
	requestStart = 4 + 4*ed25519.PublicKeySize
	requestSize  = 4 + 32 + 1 + 32
	timingStart  = requestStart + requestSize
	headerSize   = timingStart + 7
	signedSize   = 1 + 1 + 32 + 2 + 2
	replySize    = signedSize + ed25519.SignatureSize
	maxInput     = headerSize + 4*replySize
	maxTime      = 30000
)

type interval struct {
	low, high int
}

// Any one clock may be wrong. Keep the hull of the nonempty intersections
// obtained by omitting one source at a time, including single-point overlaps.
func estimate(in []interval) (interval, bool) {
	var result interval
	ok := false
	for omit := range in {
		common := interval{0, maxTime + 250}
		for j, v := range in {
			if j != omit {
				common.low = max(common.low, v.low)
				common.high = min(common.high, v.high)
			}
		}
		if common.low > common.high {
			continue
		}
		if !ok {
			result, ok = common, true
		} else {
			result.low = min(result.low, common.low)
			result.high = max(result.high, common.high)
		}
	}
	return result, ok
}

func ms(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

func evaluate(raw []byte) []byte {
	if len(raw) < headerSize || string(raw[:4]) != "IXT3" {
		return nil
	}
	timing := raw[timingStart:headerSize]
	rtt, age, floor, count := ms(timing), ms(timing[2:]), ms(timing[4:]), int(timing[6])
	if rtt > 250 || age > 5000 || floor > maxTime || count < 3 || count > 4 || len(raw) != headerSize+count*replySize {
		return nil
	}

	var keys [4][ed25519.PublicKeySize]byte
	for i := range keys {
		keys[i] = [ed25519.PublicKeySize]byte(raw[4+i*ed25519.PublicKeySize:])
		if keys[i] == [ed25519.PublicKeySize]byte{} {
			return nil
		}
		for _, previous := range keys[:i] {
			if keys[i] == previous {
				return nil
			}
		}
	}
	request := raw[requestStart:timingStart]
	if string(request[:4]) != "IQT3" || [32]byte(request[4:36]) == [32]byte{} ||
		(request[36] != 3 && request[36] != 4) || [32]byte(request[37:]) == [32]byte{} {
		return nil
	}

	prefix := append([]byte(timeDomain), request...)
	var used [4]bool
	samples := make([]interval, 0, count)
	head := raw[headerSize+1 : headerSize+34]
	if head[0] == 0 || head[0] > 8 || [32]byte(head[1:]) == [32]byte{} {
		return nil
	}
	for p := headerSize; p < len(raw); p += replySize {
		reply := raw[p : p+replySize]
		k := int(reply[0]) - 1
		if k < 0 || k >= len(keys) || used[k] || !bytes.Equal(head, reply[1:34]) {
			return nil
		}
		used[k] = true
		low, high := ms(reply[34:36]), ms(reply[36:38])
		if low > high || high > maxTime || high-low > 100 {
			return nil
		}
		signed := append(prefix, reply[:signedSize]...)
		if !ed25519.Verify(keys[k][:], signed, reply[signedSize:]) {
			return nil
		}
		samples = append(samples, interval{low, high + rtt})
	}
	result, ok := estimate(samples)
	if !ok || result.low+age < floor || result.high+age > maxTime {
		return nil
	}
	out := make([]byte, 37)
	copy(out, head)
	binary.BigEndian.PutUint16(out[33:], uint16(result.low+age))
	binary.BigEndian.PutUint16(out[35:], uint16(result.high+age))
	return out
}

func main() {
	if len(os.Args) == 1 {
		input, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
		if err == nil {
			if result := evaluate(input); result != nil {
				os.Stdout.Write(result)
				return
			}
		}
	}
	os.Stderr.WriteString("REJECT\n")
	os.Exit(1)
}
