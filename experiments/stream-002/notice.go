// STREAM-004 uses an issuer-signed projection of the two connection rules.
// All deployment identifiers and keys here belong to the public ROUTE-003 lab.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	noticeBinding = 181 // IXR4, profile, opening checkpoint, source, both OPEN contexts
	noticeBody    = noticeBinding + 8 + 80 + 2*(32+8+1)
	noticeSize    = noticeBody + ed25519.SignatureSize
	noticeUTC     = 2_000_000_000
)

var errNotice = errors.New("invalid STREAM-004 revision")

// A worker serializes Install with all forwarding decisions. The gate
// does not replace link authentication, local lease or sequence checks.
type NoticeGate struct {
	binding  [noticeBinding]byte
	public   [ed25519.PublicKeySize]byte
	rules    [2][32]byte
	revision uint64
	allowed  bool
}

func noticeBlock(parent, root []byte) [32]byte {
	var input [64]byte
	copy(input[:32], parent)
	copy(input[32:], root)
	return sha256.Sum256(input[:])
}

// NewNoticeGate pins the 80-byte packet checkpoint and issuer supplied
// locally, independent of the bytes on the network. The gate starts closed.
func NewNoticeGate(source int, pair [2][32]byte, base []byte, public []byte) (*NoticeGate, error) {
	profile := sha256.Sum256([]byte("IPvX/ROUTE-003/profile"))
	if source != 1 && source != 2 || pair[0] == pair[1] ||
		pair[0] == [32]byte{} || pair[1] == [32]byte{} ||
		len(public) != ed25519.PublicKeySize || [32]byte(public) == [32]byte{} ||
		len(base) != 80 || binary.BigEndian.Uint64(base) != 1 ||
		binary.BigEndian.Uint64(base[72:]) != noticeUTC ||
		[32]byte(base[40:]) == [32]byte{} || [32]byte(base[8:]) != noticeBlock(profile[:], base[40:72]) {
		return nil, errNotice
	}
	g := &NoticeGate{public: [32]byte(public)}
	copy(g.binding[:4], "IXR4")
	copy(g.binding[4:36], profile[:])
	copy(g.binding[36:116], base)
	g.binding[116] = byte(source)
	copy(g.binding[117:149], pair[0][:])
	copy(g.binding[149:], pair[1][:])
	for i, from := range []int{source, 3 - source} {
		id := fmt.Sprintf("IPvX/ROUTE-003/connection/%d/%d", from, 3-from)
		g.rules[i] = sha256.Sum256([]byte(id))
	}
	return g, nil
}

func (g *NoticeGate) Allowed() bool    { return g != nil && g.allowed }
func (g *NoticeGate) Revision() uint64 { return g.revision }

// Install accepts exactly one opening record and one successor. A failed
// check leaves the last authenticated state intact. The issuer attests the
// projection. The lab controller and offline replay recompute the full root.
func (g *NoticeGate) Install(raw []byte) (string, error) {
	if g == nil || g.public == [32]byte{} || len(raw) != noticeSize ||
		!bytes.Equal(raw[:noticeBinding], g.binding[:]) {
		return "", errNotice
	}
	revision := binary.BigEndian.Uint64(raw[noticeBinding:])
	if revision != g.revision+1 || revision > 2 ||
		!ed25519.Verify(g.public[:], append([]byte("IPvX/STREAM-004/revision\x00"), raw[:noticeBody]...), raw[noticeBody:]) {
		return "", errNotice
	}
	changed := ""
	for i, start := range []int{269, 310} {
		p := raw[start : start+41]
		version, status := binary.BigEndian.Uint64(p[32:]), p[40]
		if [32]byte(p) != g.rules[i] || version != uint64(status) {
			return "", errNotice
		}
		switch status {
		case 1:
		case 2:
			if changed != "" || revision != 2 {
				return "", errNotice
			}
			changed = [2]string{"data", "ack"}[i]
		default:
			return "", errNotice
		}
	}
	base, latest := g.binding[36:116], raw[189:269]
	label := "base"
	if revision == 1 {
		if !bytes.Equal(latest, base) {
			return "", errNotice
		}
	} else {
		root := latest[40:72]
		if binary.BigEndian.Uint64(latest) != 2 || binary.BigEndian.Uint64(latest[72:]) != noticeUTC ||
			[32]byte(root) == [32]byte{} || [32]byte(latest[8:]) != noticeBlock(base[8:40], root) ||
			bytes.Equal(root, base[40:72]) != (changed == "") {
			return "", errNotice
		}
		label = "keep"
		if changed != "" {
			label = changed
		}
	}
	g.revision, g.allowed = revision, changed == ""
	return label, nil
}

// NoticeFrame wraps an already authenticated issuer record with the
// outgoing link MAC. A revoked data path still carries its signed notice.
func NoticeFrame(link Link, raw []byte) ([]byte, error) {
	if !link.valid() || len(raw) != noticeSize || string(raw[:4]) != "IXR4" {
		return nil, errNotice
	}
	eth := wireEthernet(link.From, link.To)
	frame := make([]byte, 0, etherLen+noticeSize+sha256.Size)
	frame = append(frame, eth[:]...)
	frame = append(frame, raw...)
	return wireMAC(link, frame, frame), nil
}

// ReadNotice authenticates just this Ethernet hop. Call Install before
// acting on a new revision. Both notices and bulk frames use 0x88b6.
func ReadNotice(link Link, frame []byte) ([]byte, error) {
	const end = etherLen + noticeSize
	if !link.valid() || len(frame) != end+sha256.Size ||
		[etherLen]byte(frame) != wireEthernet(link.From, link.To) ||
		string(frame[etherLen:etherLen+4]) != "IXR4" ||
		!hmac.Equal(frame[end:], wireMAC(link, frame[:end], nil)) {
		return nil, errNotice
	}
	return bytes.Clone(frame[etherLen:end]), nil
}
