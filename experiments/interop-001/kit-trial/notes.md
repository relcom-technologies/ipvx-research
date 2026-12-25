# Part B. What the handout did not settle

All paths are inside the kit. "README 0.2" is `docs/proposals/bcp-0.2/README.md` (Russian),
"wire-format" is `docs/proposals/bcp-0.2/wire-format.json` (English), "BCP 0.1" is
`docs/proposals/bcp-minimal-0.1.md` (Russian), "notes N29" is
`docs/proposals/bcp-0.2-implementation-notes.md`.

The answer was frozen at 2026-12-25 01:28:26 UTC (`first.sha256`) and has not been changed since.
Nobody has compared it with anything. "Sure" below is my own estimate that the authors mean the same.

Kinds: `missing` (no rule), `ambiguous` (several readings), `contradictory` (two rules),
`russian-only` (a rule exists, only in Russian).

Of 91 cases: 81 follow from a rule in the text, 5 I am unsure about (10, 11, 15, 31, 48),
5 are guesses (19, 23, 35, 36, 37).

## Questions that change an answer

### 1. Which state fault gives which code
- **Looked in:** wire-format `validation_order` and `semantic_requirements.failure_order`; README 0.2 §2;
  BCP 0.1 §6; `experiments/interop-001/README.md` "Inputs"; `fixture-context.json` `finality_assumptions`.
- **Question:** the request switches nine state flags one at a time. The kit names the codes
  STATE_UNAVAILABLE, FINALITY_REQUIRED, STATE_CONFLICT, STATE_STALE, but no document says which flag gives
  which code. FINALITY_REQUIRED (code 20) occurs only in the numbered list `errors`; no sentence in
  the kit explains it.
- **Assumed:** wire-format has two parallel lists, "authenticated finality source, finalized state,
  consistency and age" and "availability/finality/conflict/age". I matched them item by item, and took
  "finalized state" to be the block README 0.2 §2 asks for: "финализированный, execution-validated блок
  проверяющей пары EL+CL" (a finalized, execution-validated block of the verifying EL+CL pair).

| Flag | IDs | My code | Other readings the text allows | Sure |
|---|---|---|---|---|
| `authenticated_state_channel` false | 19 | STATE_UNAVAILABLE | FINALITY_REQUIRED (`profile.json` `forbidden`: "unverified public RPC as finality proof") | guess |
| `el_cl_execution_hash_match` false | 23 | FINALITY_REQUIRED | STATE_UNAVAILABLE (README 0.2 §2: "снимок не публикуется", the snapshot is not published); STATE_CONFLICT ("consistency") | guess |
| `chain_identity_matches` false | 35 | STATE_UNAVAILABLE | PROFILE_MISMATCH (chain ID and genesis are in the profile context); FINALITY_REQUIRED | guess |
| `execution_optimistic` true | 36 | FINALITY_REQUIRED | STATE_UNAVAILABLE (listed in §2 as a condition for obtaining a snapshot) | guess |
| `el_synced` false | 37 | STATE_UNAVAILABLE | FINALITY_REQUIRED | guess |
| `finality_tag` safe, latest | 21, 22 | FINALITY_REQUIRED | STATE_UNAVAILABLE | sure, by the name of the code |
| `checkpoint_available` false | 32 | STATE_UNAVAILABLE | none; but the flag is in no document and not in the fixture | sure |
| `finalized_conflict` true | 24 | STATE_CONFLICT | none, README 0.2 §2 defines it | sure |
| `clock_trusted` false | 25 | TIME_UNTRUSTED | none, README 0.2 §2 defines it | sure |

- **Kind:** missing. One table "condition, code" in wire-format would settle it.

### 2. Code for a wrong ciphertext hash and for ciphertext that does not open
- **Looked in:** wire-format `validation_order`, `payload_values`, `routed.payload_hash`; README 0.2 §5, §6; notes N29.
- **Question:** ID 10 has valid signatures over a wrong `payload_hash`. ID 11 has valid signatures and
  hashes, but the HPKE tag does not verify. AUTH_FAILED or INVALID_PAYLOAD?
- **Assumed:** AUTH_FAILED for both. The hash is checked in the same step as the source signature, and
  `payload_values` gives INVALID_PAYLOAD only for "plaintext lengths/reserved/hash/linkage checks".
  Against it: the field is called `payload_hash`, and the sender is already authenticated by its signature.
- **Cases:** 10, 11. **Sure:** about 60 %. **Kind:** missing.

### 3. Code for a packet issued in the future or living too long
- **Looked in:** wire-format `packet_clock`, `session_clock`; README 0.2 §5 (end): such packets "отклоняются" (are rejected), no code; BCP 0.1 §8.
- **Question:** which code for `issued_at > now + 5` and for `expires - issued > 60`?
- **Assumed:** EXPIRED, the only code tied to the step "trusted clock, issued/expires lifetime" besides
  TIME_UNTRUSTED. NAME-001 does the opposite for a header from the future: TIME_UNTRUSTED.
- **Cases:** 15, 31. **Sure:** about 80 %. **Kind:** missing.

### 4. Relay without a session to the next hop
- See note 8, ID 48.

### 5. Three different orders for the framing checks
- **Looked in:** wire-format `framing_precedence` (version, size, length, reserved, profile, dimensions,
  path); wire-format `validation_order` item 1 ("framing/version/profile/reserved/lengths/MTU");
  README 0.2 §6 ("framing/version/profile/reserved/размер", размер = size).
- **Question:** which order holds when a frame has several framing faults?
- **Assumed:** `framing_precedence`, because `failure_order` says "framing_precedence then validation_order".
  It also puts reserved body fields before body dimensions; a short body has no such fields, so I check
  only the octets that exist.
- **Cases:** 5 and 6 can change with the order (a reader that finds the hop envelope from the end of the
  frame sees nonzero reserved octets there). **Sure:** yes. **Kind:** contradictory.

### 6. Is the path checked before or after the signatures and the state
- **Looked in:** wire-format `framing_precedence` last item (before any signature) against `validation_order`
  item 6 and README 0.2 §6 (after time and state).
- **Assumed:** count, duplicates, ends and hop index before the signatures; "receiver absent from path"
  of a ROUTE after the state.
- **Cases:** 27, 28, 34. I ran all later checks on them too: no case has a second fault that would show
  the order, so the answers do not depend on it. **Sure:** of the code yes, of the order no.
  **Kind:** contradictory.

### 7. Signatures are checked before the state that supplies the keys
- **Looked in:** wire-format `validation_order` items 2, 3, 5; README 0.2 §6.
- **Question:** which keys verify a frame when the state is unavailable, unfinalized or in conflict, and
  is it the key at C or at L after a rotation?
- **Assumed:** keys of the cached snapshot C; L is consulted in the authorization step only, so a revoked
  or rotated sender gives KEY_REVOKED and not AUTH_FAILED.
- **Cases:** 16, 17, 19, 21-24, 32, 35-37. Their frames are byte for byte the accepted frame of ID 43,
  so the signature step passes under any reading that has a key. **Sure:** yes for the cases, no as a
  rule for a real node. **Kind:** missing.

### 8. Relay without a session to the next hop
- **Looked in:** BCP 0.1 §9 step 5 (check that the next neighbour is available, otherwise
  NO_AUTHORIZED_ROUTE) against the 0.2 order, which has no such step; `fixture-context.json` `sessions`.
- **Question:** in ID 48 the next hop is NFT 4, and the fixture has sessions 1-3 and 3-2 only. FORWARD or
  NO_AUTHORIZED_ROUTE?
- **Assumed:** FORWARD, as 0.2 refines 0.1 and does not list the check.
- **Cases:** 48. **Sure:** about 90 %. **Kind:** contradictory.

### 9. Whose memory the pending handshake frames are
- **Looked in:** `experiments/interop-001/README.md` "Inputs": "Remember `pending_hello` at this instant.
  NFT 3 has also sent `pending_challenge`."; wire-format `handshake`; `profile.json` constants.
- **Question:** who remembers the HELLO? ID 38 is the same frame as `pending_hello`, ID 39 the same as
  `pending_challenge`, and the fixture already holds the finished session 1-3. Is a repeated HELLO a
  replay? HELLO has no time field, and there is no rule for a repeated nonce.
- **Assumed:** NFT 1 remembers its own HELLO, NFT 3 its own CHALLENGE; the preloaded session does not
  block the handshake that produced it; a repeated HELLO is accepted.
- **Cases:** 38, 39, 40. **Sure:** yes, the three action labels leave one sensible reading.
  **Kind:** ambiguous.

### 10. Names and shapes of the case assumptions
- **Looked in:** `experiments/interop-001/README.md` "Inputs"; README 0.2 §7.
- **Question:** what do the keys in `assumptions` mean? The English text names only
  `last_link_sequence`, `previous_receipt_phase`, `stored_request_hash_hex`, `checkpoint_override`.
- **Assumed, from the data:** `latest_checkpoint` sets L; `node_overrides` is keyed by the decimal NFT and
  the other two by rule ID; each entry replaces only the fields it contains; the state flags replace the
  fixture flags of the same name; a stored request hash belongs to the arriving message ID and source.
- **Cases:** 14-26, 32, 33, 35-37, 50. **Sure:** yes. **Kind:** missing; the three override names are
  explained in Russian only (README 0.2 §7).

### 11. Conditions that have a rule but no code
- **Looked in:** wire-format `semantic_requirements`, `errors`; README 0.2 §2, §4, §6.
- **Question and assumption** (no case depends on them, the choices are in `reader.py`):
  wrong EtherType, MALFORMED_HEADER; Ethernet addresses that do not match the session or the HELLO,
  AUTH_FAILED; handshake reply without a pending request, AUTH_FAILED; hop addressed to another node,
  `max_hops` out of range, ROUTE_INVALID; traffic class not matching the kind, NONCANONICAL; wrong role or
  an edge entry that does not match the path, POLICY_DENIED; packet checkpoint unknown to the receiver and
  `C.timestamp > now + 5` ("непригодное состояние", unusable state), STATE_UNAVAILABLE; receipt for an
  unknown request, UNKNOWN; session lifetime over 300 s, EXPIRED.
- **Cases:** none. **Sure:** no. **Kind:** missing.

### 12. Outer message ID of a RECEIPT or ERROR
- **Looked in:** README 0.2 §5, §6; wire-format `routed.core_fields`, `receipt_plaintext`.
- **Question:** the plaintext carries the original message ID. Does the outer `message_id` repeat it or is
  it a new one? The text says only that the outer `request_hash` refers to the original request.
- **Assumed, from the data:** it repeats it (true in 45-47 and 49-51); a mismatch would be INVALID_PAYLOAD.
- **Cases:** 49-51. **Sure:** yes for the cases. **Kind:** missing.

### 13. AUTH_FAILED is never tied to a failed signature
- **Looked in:** wire-format `errors`, `validation_order`; README 0.2 §6; notes N29.
- **Question:** the text gives AUTH_FAILED explicitly only for a session of the wrong pair (N29). Bad hop
  signature, bad source signature, wrong immutable hash?
- **Assumed:** AUTH_FAILED for all three.
- **Cases:** 8, 9, 12. **Sure:** yes, by the name. **Kind:** missing.

### 14. What a receiver of a ROUTE checks beyond the path itself
- **Looked in:** wire-format `semantic_requirements.route`; README 0.2 §4; `experiments/route-001/README.md` step 2.
- **Question:** must the receiver own an active edge to the first node of the path before it caches the
  route, and which roles must the path nodes have?
- **Assumed:** the own edge is checked when a route is chosen, not when it is cached; the origin needs the
  endpoint role, all others the router role.
- **Cases:** 41, 42; both receivers have the edge, so nothing changes. **Sure:** half. **Kind:** ambiguous.

### 15. NAME-001, small gaps
- **Looked in:** `experiments/name-001/README.md` "Root and proof bytes", "State transitions and errors".
- **Questions and assumptions:** NODE_CHANGED for "inactive or inconsistent" node data: I compare NFT,
  owner, epoch and activity (61-63); `trusted: false` is described as a local input only, I read it as
  untrusted time (71); a record with `valid from` not before `expires` has no named outcome, mine is
  EXPIRED (no case).
- **Cases:** 61-63, 71. **Sure:** yes. **Kind:** ambiguous. Everything else for IDs 52-91 is stated.

## Rules that exist in Russian only

16. README 0.2 (27 KB) and BCP 0.1 (48 KB) have no English text, and nothing says which language decides.
    `START.md` sends an English reader to README 0.2 for IDs 1-51 without a warning. Decisive rules that
    I found only there:
    - §2: the conditions for a snapshot, the definitions of STATE_CONFLICT and TIME_UNTRUSTED, and that
      both C and L are checked and a revocation in L wins (16-18, 24-26). `experiments/interop-001/README.md`
      mentions L without explaining its role.
    - §6: deduplication by `(kind, source NFT, message_id)` and MESSAGE_CONFLICT (33); the receipt
      transitions ACCEPTED to COMPLETED (49, 50). wire-format has one line on the second.
    - §7: what the override fields mean (16-18, 26).
    - §4: route choice by cost, then number of edges, then NFT bytes. wire-format `route_cost` leaves out the
      number of edges.
    - BCP 0.1 §7, §9, §10: session states, processing order at a relay, journal before side effects.
    **Kind:** russian-only.

## Contradictions and holes I met, no case depends on them

17. Retry timing. `profile.json`: `attempt_timeout_seconds` 5, `max_attempts` 3, `data_per_session_inflight` 1,
    and wire-format `constant_changes` forbids tuning them. `experiments/stream-001/README.md`: up to eight
    outstanding, retries after 1, 2 and 4 s. `experiments/route-004/README.md`: one retry after 1 s.
    **Kind:** contradictory.
18. Route ranking. README 0.2 §4 stops at the NFT path. `experiments/route-001/README.md` step 3 adds rule
    IDs with versions and the session ID. The roadmap (items 3, 10) says the core sorts "on the first three
    criteria only". Two nodes can therefore choose differently between equal paths. **Kind:** contradictory.
19. Marker `IXR4` names two unrelated records: the handover certificate of
    `experiments/bootstrap-004/README.md` and the 415-byte policy revision of
    `experiments/stream-004/README.md`. EtherType 0x88B6 carries `IXA1` (compact-004), `IXB2` (stream-002)
    and `IXR4` (stream-004); 0x88B5 carries BCP0, `IXC1` and the `IXQ2`/`IXE2`/`IXU2` start-up frames.
    There is no allocation table. **Kind:** contradictory.
20. `experiments/compact-001/README.md` builds a context from "DATA, RECEIPT or ERROR";
    `experiments/compact-003/README.md` says "Only DATA and RECEIPT are candidates". **Kind:** contradictory.
21. Links that lead nowhere: of 888 relative links in the kit's Markdown files, 242 distinct targets are not in the
    archive. Leaving out programs and answers is announced; these documents are needed and are missing too:
    the root `README.md` (rights), `docs/ipvx-architecture-draft.md`, the `rfc/` files,
    `docs/proposals/bcp-0.2-light-client/profile.json`, `contracts/bcp02/`,
    `experiments/route-006` to `route-008` (session replacement, crossed HELLOs, lost handshake frames),
    `experiments/bootstrap-007` to `bootstrap-016`, `experiments/bcp02-net-001-l` (state refresh). The Internet-Drafts
    are linked on the web only. **Kind:** missing.

## Places that give away an expected answer

- IDs 29 and 30: notes N29 ("must therefore produce local AUTH_FAILED before decryption", "then returns
  INVALID_PAYLOAD"); `docs/ipvx-roadmap.md` items 18, 19 ("The observed codes were 6 and 19");
  `experiments/interop-001/README.md` "Inputs" ("The former fails link authentication before payload validation").
  My reader reaches both by calculation: 29 because the session belongs to the pair 1-3, 30 because the
  decrypted text has another hash.
- ID 48: README 0.2 §7 lists the frame at the MTU limit next to the good examples ("граничный MTU").
- IDs 38-51: `experiments/interop-001/README.md` "Outputs" lists the six success labels, one per kind and role.
- The numbering groups related faults (8-12 authentication, 14-15 time, 19-25 state). I noticed this while
  weighing notes 1 and 2. It speaks for AUTH_FAILED in 10 and 11 and does not decide note 1. The choices
  rest on the texts quoted above.

## Reading rules

- I read only the kit and wrote only into `work/`. No network, no other agents, no search of the disk.
- The tool that runs me put some text into my context without being asked: the repository's `AGENTS.md`,
  the user's personal instruction file, the current branch name with five commit titles, and the title of
  one memory note. I opened none of these files. They say nothing about expected answers.
- When an output was too long, that tool saved a copy outside the kit. I did not open the copies and read
  the originals in smaller pieces.

## Checks I made on my own reader

- HPKE reproduces the known answer in `docs/proposals/bcp-0.2/rfc9180-reference.json`.
- `profile_id`, both session IDs and every signature of the accepted frames come out of the published
  byte strings.
- I changed single octets in all 18 accepted inputs (every octet, or every third in frames of 600 octets
  or more) and cut them at many lengths: none of the changed inputs was accepted, and the reader never crashed.
- These checks show that the reader is consistent with the text as I read it. They cannot show that notes
  1-3 are read the way the authors meant.
