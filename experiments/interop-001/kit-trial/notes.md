# Part B. What the handout did not settle

All paths are inside the kit. Short names: "README 0.2" is `docs/proposals/bcp-0.2/README.md` (Russian),
"wire-format" is `docs/proposals/bcp-0.2/wire-format.json` (English), "BCP 0.1" is
`docs/proposals/bcp-minimal-0.1.md` (Russian), "N29 notes" is
`docs/proposals/bcp-0.2-implementation-notes.md` (English).

The answer was frozen at 2026-12-25 01:28:26 UTC (`first.sha256`) and has not been changed since.
Nobody has compared it with anything. "Sure" is my own estimate that the authors mean the same.

Kinds: `missing` (no rule), `ambiguous` (several readings), `contradictory` (two rules),
`russian-only` (the rule exists, but only in Russian).

Of 91 cases, 81 follow from a rule or from the plain name of a code, 5 I am unsure about
(10, 11, 15, 31, 48) and 5 are guesses (19, 23, 35, 36, 37).

## Questions behind an answer

### 1. Which state fault gives which code
- **Looked in:** wire-format `validation_order`, `semantic_requirements.failure_order`, `errors`;
  README 0.2 §2; BCP 0.1 §6; `experiments/interop-001/README.md` "Inputs"; `fixture-context.json`
  `finality_assumptions`.
- **Question:** the request switches nine state flags, one per case. README 0.2 §2 names the code for two
  of them (conflict, clock). For the others no document does. FINALITY_REQUIRED occurs in the whole
  kit once, as number 20 in the list `errors`.
- **Assumed:** wire-format has two parallel lists, "authenticated finality source, finalized state,
  consistency and age" and "availability/finality/conflict/age". I matched them item by item and took
  "finalized state" to be the block README 0.2 §2 asks for: "финализированный, execution-validated блок
  проверяющей пары EL+CL" (a finalized, execution-validated block of the verifying EL+CL pair).

| Flag | ID | My code | Other readings the text allows | Sure |
|---|---|---|---|---|
| `authenticated_state_channel` false | 19 | STATE_UNAVAILABLE | FINALITY_REQUIRED (`profile.json` forbids "unverified public RPC as finality proof") | guess |
| `el_cl_execution_hash_match` false | 23 | FINALITY_REQUIRED | STATE_UNAVAILABLE (§2: "снимок не публикуется", the snapshot is not published); STATE_CONFLICT (the word consistency above) | guess |
| `chain_identity_matches` false | 35 | STATE_UNAVAILABLE | PROFILE_MISMATCH (chain ID and genesis are part of the profile); FINALITY_REQUIRED | guess |
| `execution_optimistic` true | 36 | FINALITY_REQUIRED | STATE_UNAVAILABLE (§2 lists it as a condition for obtaining a snapshot) | guess |
| `el_synced` false | 37 | STATE_UNAVAILABLE | FINALITY_REQUIRED | guess |
| `finality_tag` safe, latest | 21, 22 | FINALITY_REQUIRED | STATE_UNAVAILABLE | sure, by the name of the code |
| `checkpoint_available` false | 32 | STATE_UNAVAILABLE | none; the flag itself is described nowhere | sure |
| `finalized_conflict` true | 24 | STATE_CONFLICT | none, §2 names the code | sure |
| `clock_trusted` false | 25 | TIME_UNTRUSTED | none, §2 names the code | sure |

- **Kind:** missing. One table "condition, code" in wire-format would settle it.

### 2. Code for a wrong ciphertext hash and for a ciphertext that does not open
- **Looked in:** wire-format `validation_order`, `payload_values`, `routed`; README 0.2 §5, §6; N29 notes.
- **Question:** ID 10 has valid signatures over a wrong `payload_hash`. ID 11 has valid signatures and
  hashes, but the HPKE tag does not verify. AUTH_FAILED or INVALID_PAYLOAD?
- **Assumed:** AUTH_FAILED for both. wire-format checks the hash in the same step as the source signature,
  and `payload_values` gives INVALID_PAYLOAD for "plaintext lengths/reserved/hash/linkage checks" only.
  Against it: README 0.2 §6 makes "payload hash" a step of its own, and the sender is already authenticated.
- **Cases:** 10, 11. **Sure:** about 60 %. **Kind:** missing.

### 3. Code for a packet issued in the future or living too long
- **Looked in:** wire-format `packet_clock`, `session_clock`; README 0.2 §5, last lines; BCP 0.1 §8.
- **Question:** which code for `issued_at > now + 5` and for `expires - issued > 60`? README 0.2 only says
  "отклоняются" (are rejected).
- **Assumed:** EXPIRED, the only time code besides TIME_UNTRUSTED. NAME-001 does the opposite for a
  header from the future: TIME_UNTRUSTED.
- **Cases:** 15, 31. **Sure:** about 80 %. **Kind:** missing.

### 4. AUTH_FAILED is never tied to a failed signature
- **Looked in:** wire-format `errors`, `validation_order`; README 0.2 §6; N29 notes; `experiments/stack-003/README.md`.
- **Question:** the text gives AUTH_FAILED by name in two situations: a session of another pair (N29 notes)
  and an old frame after a restart (stack-003). What about a bad hop signature, a bad source signature,
  a wrong immutable hash?
- **Assumed:** AUTH_FAILED for all three.
- **Cases:** 8, 9, 12. **Sure:** yes, by the name. **Kind:** missing.

### 5. Three different orders for the framing checks
- **Looked in:** wire-format `framing_precedence` (version, size, declared length, reserved, profile, layout,
  path); wire-format `validation_order` item 1 ("framing/version/profile/reserved/lengths/MTU");
  README 0.2 §6 ("framing/version/profile/reserved/размер", the last word means size).
- **Question:** which order holds when a frame has several framing faults?
- **Assumed:** `framing_precedence`, because `failure_order` says "framing_precedence then
  validation_order". It puts reserved body fields before the body layout. A short body has no such fields,
  so I check only the octets that exist, counted from the start.
- **Cases:** in the order of `validation_order` ID 6 becomes MALFORMED_HEADER, because lengths come before
  MTU: the frame has 1,501 octets and its layout needs 1,500. If such a reader also finds the hop envelope from
  the end of the frame, 5 and 6 become NONCANONICAL. **Sure:** yes. **Kind:** contradictory.

### 6. Is the path checked before the signatures or after the state
- **Looked in:** wire-format `framing_precedence`, last item (before any signature), against
  `validation_order` item 6 and README 0.2 §6 (after time and state).
- **Assumed:** count, duplicates, ends and hop index before the signatures; "receiver absent from path"
  of a ROUTE after the state.
- **Cases:** 27, 28, 34. I ran all later checks on them too: no second fault in them would change the code
  under the other order. **Sure:** of the code yes, of the order no. **Kind:** contradictory.

### 7. Signatures are checked before the state that supplies the keys
- **Looked in:** wire-format `validation_order` items 2, 3 and 5; README 0.2 §6.
- **Question:** which keys verify a frame when the state is unavailable, not finalized or in conflict,
  and is it the key at C or at L after a rotation?
- **Assumed:** the keys of the cached snapshot C. L is consulted in the authorization step only, so a
  revoked or rotated sender gives KEY_REVOKED and not AUTH_FAILED.
- **Cases:** 16, 17, 19, 21-24, 32, 35-37. Their frames are byte for byte the accepted frame of ID 43, so
  the signatures pass. **Sure:** yes for the cases, no as a rule for a real node. **Kind:** missing.

### 8. Relay without a session to the next hop
- **Looked in:** BCP 0.1 §9 step 5 (check that the next neighbour is available, otherwise
  NO_AUTHORIZED_ROUTE) against the order of checks in 0.2, which has no such step; `fixture-context.json` `sessions`.
- **Question:** in ID 48 the next hop is NFT 4, and the fixture has sessions 1-3 and 3-2 only. FORWARD or
  NO_AUTHORIZED_ROUTE?
- **Assumed:** FORWARD, because 0.2 refines 0.1 and does not list the check.
- **Cases:** 48. **Sure:** about 90 %. **Kind:** contradictory.

### 9. Whose memory the pending handshake frames are
- **Looked in:** `experiments/interop-001/README.md` "Inputs": "Remember `pending_hello` at this instant.
  NFT 3 has also sent `pending_challenge`."; wire-format `handshake`; `profile.json` constants.
- **Question:** who remembers the HELLO? ID 38 is the same frame as `pending_hello`, ID 39 the same as
  `pending_challenge`, and the fixture already holds the finished session 1-3. Is a repeated HELLO a
  replay? HELLO has no time field, and there is no rule for a repeated nonce.
- **Assumed:** NFT 1 remembers its own HELLO, NFT 3 its own CHALLENGE; the preloaded session does not
  block the handshake that produced it; a repeated HELLO is accepted.
- **Cases:** 38, 39, 40. **Sure:** yes, the action labels leave one sensible reading. **Kind:** ambiguous.

### 10. Keys and shapes of the case assumptions
- **Looked in:** `experiments/interop-001/README.md` "Inputs"; README 0.2 §7.
- **Question:** the English text explains the overrides in general (nodes, edges and connections change L
  only, `checkpoint_override` selects C, L defaults to C). It does not give their JSON form, does not
  mention `latest_checkpoint`, and calls all flags "the fixture clock and finality flags".
- **Assumed, from the data:** `latest_checkpoint` is the checkpoint of L; `node_overrides` is keyed by the
  decimal NFT, the other two by rule ID; an entry replaces only the fields it contains; a stored request
  hash belongs to the arriving source and message ID.
- **Cases:** 14-26, 32, 33, 35-37, 50. **Sure:** yes. **Kind:** missing.

### 11. Conditions that have a rule but no code
- **Looked in:** wire-format `semantic_requirements`, `errors`; README 0.2 §2, §4, §6.
- **Question:** which code? **Assumed:** wrong EtherType, MALFORMED_HEADER; Ethernet addresses that do not match
  the session or the HELLO, AUTH_FAILED; a handshake reply without a pending request, AUTH_FAILED; a hop
  addressed to another node and `max_hops` out of range, ROUTE_INVALID; traffic class not matching the
  kind, NONCANONICAL; wrong role, or an edge entry that does not match the path, POLICY_DENIED; packet
  checkpoint unknown to the receiver and `C.timestamp > now + 5` ("непригодное состояние", unusable state),
  STATE_UNAVAILABLE; receipt for an unknown request, UNKNOWN; session lifetime over 300 s, EXPIRED.
- **Cases:** none depends on them. **Sure:** no. **Kind:** missing.

### 12. Outer message ID of a RECEIPT or ERROR
- **Looked in:** README 0.2 §5, §6; wire-format `routed`, `receipt_plaintext`.
- **Question:** the plaintext carries the original message ID. Does the outer `message_id` repeat it, or is
  it a new one? The text says only that the outer request hash refers to the original request.
- **Assumed, from the data:** it repeats it (true in 45-47 and 49-51). I return INVALID_PAYLOAD otherwise.
- **Cases:** 49-51. **Sure:** yes for the cases. **Kind:** missing.

### 13. What a receiver of a ROUTE checks beyond the path itself
- **Looked in:** wire-format `semantic_requirements.route`; README 0.2 §4; `experiments/route-001/README.md` step 2.
- **Question:** must the receiver own an active edge to the first node of the path before it caches the
  route, and which roles must the path nodes have?
- **Assumed:** the own edge is checked when a route is chosen, not when it is cached; the origin needs the
  endpoint role, all others the router role.
- **Cases:** 41, 42. Both receivers have the edge, so nothing changes. **Sure:** half. **Kind:** ambiguous.

### 14. Small gaps in NAME-001
- **Looked in:** `experiments/name-001/README.md` "Root and proof bytes", "State transitions and errors".
- **Questions and assumptions:** "inactive or inconsistent" node data (NODE_CHANGED): I compare NFT, owner,
  epoch and activity; `trusted: false` is not explained, I read it as untrusted time; a record whose
  `valid from` is not before `expires` has no named outcome, mine is EXPIRED (no case).
- **Cases:** 61-63, 71. **Sure:** yes. **Kind:** ambiguous. Everything else for IDs 52-91 is stated.

## Rules that exist in Russian only

15. README 0.2 (27 KB) and BCP 0.1 (48 KB) have no English text, and nothing says which language decides.
    `START.md` sends an English reader to README 0.2 for IDs 1-51 without a warning. Decisive rules that I
    found only there:
    - §2: the conditions for a snapshot; what STATE_CONFLICT and TIME_UNTRUSTED mean for a packet; that a
      revocation in L overrides C (16-18, 24-26). In English, `experiments/interop-001/README.md` names L
      without this rule, and `experiments/route-001/README.md` says "against both C and L" for a sender.
    - §6: duplicates are found by `(kind, source NFT, message_id)`, another request under the same key is
      MESSAGE_CONFLICT (33); ERROR does not undo COMPLETED.
    - §4: route choice by cost, then number of edges, then NFT bytes. wire-format `route_cost` leaves out
      the number of edges.
    - BCP 0.1 §7, §9, §10: session states, processing order at a relay, journal before side effects.

    **Cases:** 16-18, 24-26, 33. **Sure:** yes. **Kind:** russian-only.

## Contradictions and holes I met that no case depends on

16. Retry timing. `profile.json`: `attempt_timeout_seconds` 5, `max_attempts` 3,
    `data_per_session_inflight` 1, and wire-format `constant_changes` forbids tuning them.
    `experiments/stream-001/README.md`: up to eight outstanding, waits of 1, 2 and 4 s.
    `experiments/route-004/README.md`: one retry after 1 s. The roadmap (item 9) knows this and tells
    testers to "predeclare one retry schedule". **Kind:** contradictory.
17. Route ranking. README 0.2 §4 stops at the NFT path. `experiments/route-001/README.md` step 3 adds rule
    IDs with versions and the session ID. The roadmap (items 3, 10) says the core "sorts on the first
    three criteria only". Two nodes can choose differently between equal paths. **Kind:** contradictory.
18. Marker `IXR4` names two unrelated records: the handover proof of `experiments/bootstrap-004/README.md`
    and the 415-byte policy revision of `experiments/stream-004/README.md`. EtherType 0x88B6 carries
    `IXA1` (compact-004), `IXB2` (stream-002) and `IXR4` (stream-004). There is no allocation table.
    **Kind:** contradictory.
19. `experiments/compact-001/README.md` builds a context from a "DATA, RECEIPT or ERROR" frame;
    `experiments/compact-003/README.md` says "Only DATA and RECEIPT are candidates". **Kind:** contradictory.
20. Links that lead nowhere. The Markdown files hold 888 relative links; 242 different targets are not in
    the archive. Leaving out programs and answers is announced. These are needed and missing too: the root
    `README.md` (rights), `docs/ipvx-architecture-draft.md`, the `rfc/` files,
    `docs/proposals/bcp-0.2-light-client/profile.json`, `contracts/bcp02/`, `experiments/route-006` to
    `route-008` (session replacement, crossed HELLOs, lost handshake frames), `experiments/bootstrap-007`,
    `bootstrap-013`, `bootstrap-016`, `experiments/bcp02-net-001-l` (state refresh). The Internet-Drafts are
    web links. **Kind:** missing.

## Places that give away an expected answer

- IDs 29 and 30: N29 notes ("must therefore produce local **AUTH_FAILED before decryption**", "then returns
  **INVALID_PAYLOAD**"); `docs/ipvx-roadmap.md` items 18, 19 ("The observed codes were 6 and 19");
  `experiments/interop-001/README.md` "Inputs" ("The former fails link authentication before payload
  validation"). My reader reaches both by calculation: 29 because the session belongs to the pair 1-3,
  30 because the decrypted text has another hash.
- ID 48: README 0.2 §7 lists "граничный MTU" (the frame at the MTU limit) next to the good examples, which
  hints that it is accepted.
- The numbering groups related faults (8-12 authentication, 14-15 time, 19-25 state). I noticed this
  while weighing notes 1 and 2. It speaks for AUTH_FAILED in 10 and 11 and does not decide note 1. The
  choices rest on the texts quoted above.

## Reading rules

- I read only the kit and wrote only into `work/`. No network, no other agents, no search of the disk.
- The program that runs me put project text into my context without being asked: the repository's
  `AGENTS.md`, the user's personal instruction file, the branch name, recent commit titles, four names of
  uncommitted files, the title of one memory note and the path of a shared notes folder. I opened none of
  them. They say nothing about expected answers.
- When an output was too long, that program saved a copy outside the kit. I did not open the copies and
  read the originals in smaller pieces.
- After the freeze I used two small scripts of my own (search in the kit, damage test) and deleted them.

## Checks I made on my own reader

- HPKE reproduces the known answer in `docs/proposals/bcp-0.2/rfc9180-reference.json`.
- `profile_id`, both session IDs and every signature of the accepted frames come out of the published
  byte strings.
- I changed single octets in all 21 accepted inputs (IDs 38-56, 68, 69; every octet, or every third in inputs of
  600 octets or more), cut them at many lengths and added one octet: 7,602 changed inputs, none
  accepted, no crash.
- These checks show that the reader agrees with the text as I read it. They cannot show that I read
  notes 1-3 the way the authors meant.
