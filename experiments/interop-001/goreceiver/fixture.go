package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
)

// Fixture NFT numbers in JSON are small. Packet fields and node lookups
// always use the full 32 bytes, including for unknown identifiers.
type checkpoint struct {
	Number, Timestamp uint64
	Block             string `json:"block_hash_hex"`
	Root              string `json:"state_root_hex"`
}

func (c checkpoint) bytes() []byte {
	b := binary.BigEndian.AppendUint64(nil, c.Number)
	b = append(b, unhex(c.Block)...)
	b = append(b, unhex(c.Root)...)
	return binary.BigEndian.AppendUint64(b, c.Timestamp)
}

type node struct {
	NFT           string `json:"nft_hex"`
	Owner         string `json:"owner_hex"`
	Epoch         uint64 `json:"key_epoch"`
	Signing       string `json:"signing_public_key_hex"`
	Encryption    string `json:"encryption_public_key_hex"`
	Secret        string `json:"public_test_encryption_key_hex"`
	MAC           string `json:"mac_hex"`
	Roles, Status byte
}

type rule struct {
	ID      string `json:"rule_id_hex"`
	Version uint64
	Status  byte
	Max     uint64 `json:"max_ciphertext"`
	Mask    uint64 `json:"traffic_mask"`
}

type edge struct {
	rule
	From  uint64 `json:"from_nft"`
	To    uint64 `json:"to_nft"`
	Start uint64 `json:"from_epoch"`
	End   uint64 `json:"to_epoch"`
	Cost  uint32
}

type connection struct {
	rule
	From    uint64   `json:"source_nft"`
	To      uint64   `json:"destination_nft"`
	Start   uint64   `json:"source_epoch"`
	End     uint64   `json:"destination_epoch"`
	Limit   byte     `json:"max_hops"`
	Allowed []string `json:"allowed_edges_hex"`
}

type session struct {
	ID         string `json:"session_id_hex"`
	Transcript string `json:"transcript_hex"`
	Expiry     uint64 `json:"expires_at"`
}

type sent struct {
	Source      uint64 `json:"requester_nft"`
	Destination uint64 `json:"responder_nft"`
	Message     string `json:"message_id_hex"`
	Hash        string `json:"request_hash_hex"`
}

type flags struct {
	Trusted       bool   `json:"clock_trusted"`
	Authenticated bool   `json:"authenticated_state_channel"`
	Chain         bool   `json:"chain_identity_matches"`
	Consensus     bool   `json:"cl_synced"`
	Execution     bool   `json:"el_synced"`
	Match         bool   `json:"el_cl_execution_hash_match"`
	Optimistic    bool   `json:"execution_optimistic"`
	Conflict      bool   `json:"finalized_conflict"`
	Tag           string `json:"finality_tag"`
}

type fixtureContext struct {
	Fixture     bool   `json:"fixture_only"`
	Online      bool   `json:"network_access_allowed"`
	Profile     string `json:"profile_id_hex"`
	Context     string `json:"context_hex"`
	Checkpoint  checkpoint
	Now         uint64
	Finality    flags `json:"finality_assumptions"`
	Nodes       []node
	Edges       []edge
	Connections []connection
	Sessions    []session
	Outbox      []sent `json:"initial_requester_outbox"`
}

type conditions struct {
	flags
	Available   bool `json:"checkpoint_available"`
	Now         uint64
	C           checkpoint                 `json:"checkpoint_override"`
	L           *checkpoint                `json:"latest_checkpoint"`
	Floor       uint64                     `json:"last_link_sequence"`
	Stored      string                     `json:"stored_request_hash_hex"`
	Phase       byte                       `json:"previous_receipt_phase"`
	Nodes       map[string]json.RawMessage `json:"node_overrides"`
	Edges       map[string]json.RawMessage `json:"edge_overrides"`
	Connections map[string]json.RawMessage `json:"connection_overrides"`
}

// A snapshot pair belongs to exactly one trial. Never carry overrides,
// replay floors or deduplication entries across trial boundaries.
type pair[T any] struct{ original, current T }

func update[T any](base T, change json.RawMessage) (pair[T], error) {
	next := base
	var err error
	if change != nil {
		err = json.Unmarshal(change, &next)
	}
	return pair[T]{base, next}, err
}

type state struct {
	local                     id
	profile, hello, challenge []byte
	nodes                     map[id]pair[node]
	edges                     map[id]pair[edge]
	policies                  map[id]pair[connection]
	sessions                  map[id]session
	// When enabled by STACK-005, one inbound sequence floor per
	// local session. The standalone reader retains isolated trials.
	floors map[id]uint64
	outbox []sent
	test   conditions
}

func (r *request) prepare(t trial) (*state, error) {
	c := r.Context
	s := &state{local: nft(t.Receiver), profile: unhex(c.Profile), hello: unhex(r.Hello)[44:],
		challenge: unhex(r.Challenge)[44:], nodes: make(map[id]pair[node]), edges: make(map[id]pair[edge]),
		policies: make(map[id]pair[connection]), sessions: make(map[id]session), outbox: c.Outbox,
		test: conditions{flags: c.Finality, Now: c.Now, C: c.Checkpoint, Available: true}}
	if sha256.Sum256(unhex(c.Context)) != id(s.profile) {
		return nil, errors.New("fixture context mismatch")
	}
	if err := json.Unmarshal(t.Assumptions, &s.test); err != nil {
		return nil, err
	}
	if s.test.L == nil {
		s.test.L = &s.test.C
	}
	for _, n := range c.Nodes {
		key := id(unhex(n.NFT))
		if !zero(key[:24]) {
			return nil, errors.New("large fixture override ID")
		}
		v, err := update(n, s.test.Nodes[strconv.FormatUint(u64(key[24:]), 10)])
		if err != nil {
			return nil, err
		}
		s.nodes[key] = v
	}
	for _, e := range c.Edges {
		v, err := update(e, s.test.Edges[e.ID])
		if err != nil {
			return nil, err
		}
		s.edges[id(unhex(e.ID))] = v
	}
	for _, p := range c.Connections {
		next := p
		// JSON arrays may reuse the destination slice's backing array.
		// Keep C, L and the next trial independent.
		next.Allowed = slices.Clone(p.Allowed)
		v, err := update(next, s.test.Connections[p.ID])
		if err != nil {
			return nil, err
		}
		v.original = p
		s.policies[id(unhex(p.ID))] = v
	}
	for _, v := range c.Sessions {
		transcript := unhex(v.Transcript)
		if len(transcript) != 248 || sha256.Sum256(input("session", s.profile, transcript)) != id(unhex(v.ID)) || u64(transcript[240:]) != v.Expiry {
			return nil, errors.New("fixture session mismatch")
		}
		s.sessions[id(unhex(v.ID))] = v
	}
	return s, nil
}
