# IPvX Research

Public research and draft RFC portal for IPvX. Static HTML/CSS/JavaScript, local IBM Plex fonts, public sanitized evidence snapshots. The portal itself uses ordinary IP/DNS/HTTPS; experimental native Ethernet delivery is a separate lab.

## 1 January 2027 · Linux relay and local registry

In R20, two Macs exchanged four 568-byte DATA packets and four receipts
through a Linux VM on the first Mac. One link was virtual and one used USB
NCM without IP. R21 and R22 tested forwarding and withdrawal over virtual
Ethernet. R22 completed 12 runs on one ARM64 Linux kernel, including six
with the amd64 binary in compatibility mode. One operator controlled all
three experiments. NET-003 is still open.

[Report](docs/linux-relay.md) · [Отчёт](docs/linux-relay-ru.md) · [Results](data/linux-relay.json)

## 1 January 2027 · Two Macs over USB-C

Two physical Macs exchanged 512 bytes in each direction and verified signed
receipts with IPv4 and IPv6 disabled on the direct USB NCM link. One operator,
one implementation and a simulated registry. The two Macs were direct neighbours in Auto 4.

[Field report](docs/node-004-usb.md) · [Отчёт](docs/node-004-usb-ru.md) · [Frame summary](data/node-004-usb.json)

## Developer lab

[Try the lab](https://ipvx.org/developers.en.html) · [На русском](https://ipvx.org/developers.html) · [Run locally](experiments/developer-lab/README.md) · [Build and verify](experiments/developer-lab/reproduce.md) · [Plan](docs/ipvx-1.0-developer-lab.md)

The 0.1 Developer Preview demonstrates how a sender retries a file block when a
receipt is lost. Inspect the counters at both endpoints, then reproduce 11 cases
on one computer with a fixture registry. The preview requires Python 3.13.
The desktop installer and tests on physical links are separate milestones.

## IPvX 1.0

The [implementation roadmap](docs/ipvx-roadmap.md) starts with
[NET-001-L](experiments/bcp02-net-001-l/README.md). The release test is whether
another manufacturer can implement IPvX from the published specification,
interoperate with other implementations and operate without Relcom services.
The milestones are proposed targets. The current wire version is BCP 0.2.

Implementers can start with the [offline comparison kit](experiments/interop-001/README.md).
It exports 91 packet and name cases without requiring a network or vendor
account. The [C99 decoder](experiments/wire-001/README.md) reads BCP frames
and capture files. [STACK-001](experiments/stack-001/README.md) joins the
prototypes in a four-process transfer with a relay exit and revocation.
[STACK-002](experiments/stack-002/README.md) runs the full framing over
isolated Linux virtual Ethernet. Its small public capture can be verified
offline with the included test keys and signed statements.
[The architecture draft](docs/ipvx-architecture-draft.md) is a working
copy for discussion before any IETF submission. The
[visual walkthrough](https://ipvx.org/architecture.en.html#process)
traces a browser request and a receipt. The
[42-node map](assets/process/routes.html) replays three local routing outcomes.

The [18 December read-only Sepolia series](experiments/bcp02-net-001-l/README.md#9-проверка-окон-18-декабря-2026-года)
stopped at the fourth mandatory read. The [20 December series](experiments/bcp02-net-001-l/preflight/diagnostic-20261220.json)
verified the three contract runtimes and links in four closed windows.
The live NET-001-L delivery experiment is still pending.

## Run

Python 3: `python3 -m http.server 8091 --bind 127.0.0.1`, then open http://127.0.0.1:8091/ . The static preview needs no npm, server secrets or private database. Authentication requires the separate server-side service; it is not simulated as a successful sign-in by this preview. Rebuild owned page sources with `python3 scripts/build_portal.py`.

## Checks

Install the pinned sign-in test dependencies first: `python3 -m pip install -r infra/auth-requirements.lock`.

`python3 -m unittest discover -s scripts -p 'test_*.py'`

`python3 scripts/check_site.py`

Browser CI checks desktop/tablet/mobile, keyboard trace controls, navigation, proposal drafting, no overflow and JS errors using the production static handler and its content security policy. Source ZIP for Relcom excludes Git, internal design notes, CI captures and all secrets.

The MCP hosting draft was prepared through https://resources.relcom.com/mcp but never activated or charged. On 2026-10-27 the owner declined a new subscription and selected the existing IPvX infrastructure for ipvx.org instead. The separate static service in `infra/` binds only to the existing observer's internal address and is published through the normal relcom-infra ingress. See `infra/README.md`. This does not activate a Resources plan or expose the lab controller.

## Contribute

Read RFC-0003 and governance.json. A public proposal and authenticated majority vote are required before admission. The initial electorate contains only the owner; this is bootstrap, not independent community approval. Votes never deploy code or issue credentials. External model code is never executed automatically by a GitHub issue or a vote.

All project RFCs, including RFC-0005–0007, are drafts, not IETF RFCs. The full private lab implementation is separate and is not included in this repository. Evidence snapshots distinguish real measurements from modeling and describe retained failures.

## Content and dependency rights

Original project publications remain attributed to their authors. Font files include their upstream license. Qwen weights are not distributed by this portal; the experiment refers to the official Apache-2.0 model and pinned SHA-256. A general contribution/source licensing policy remains an open governance question; do not assume a license for unrelated upstream work.

## Participant account, blog and history

`account.html` uses the same-origin `/auth/session` endpoint and redirects sign-in and registration to Relcom ID through `/auth/login`. Logout is an ordinary POST to `/auth/logout`; sessions and tokens remain server-side. A plain static preview deliberately cannot authenticate. See the auth service documentation for deployment configuration. Sign-in verifies the browser account/email as returned by Relcom ID; it grants no votes, network membership, AgentID or KYC status. Public proposals and research material remain readable without sign-in.

`blog.html` reads the public Relcom Press latest-article feed using local JavaScript, credentials omitted. It renders titles/excerpts as text and accepts article URLs only on `https://ipvx.press.relcom.org`. Loading, empty and failed states retain the direct blog link. No third-party script or raw article HTML is embedded. CSP must permit only the documented Press feed origin in `connect-src`.

`history.html` is generated from the append-only `history/events.jsonl` and attributed `history/participants.json`. Rebuild after adding a new author record. Draft RFC rows are discovered from the actual `rfc/*.md` files. The measured LLM table/transcripts remain embedded statically by the generator before optional browser refresh.

## Strict devices and collaborative RFCs

RFC-0006 specifies a complete no-IP node: offline image/weights, endpoint-owned keys,
local model connection through Unix sockets, AF_PACKET Ethernet and console management.
The separate experiment in experiments/strict-native compiles Linux without INET/IPv6
and boots three guests. Its signed SHA-256 tasks test transport with fixed routes and
TOFU; they are not a language-model or physical-hardware result. Actual run receipts,
including failed runs, are required before claiming runtime success.

RFC pages use exact same-origin /community/v1 routes. Verified participants submit
pending comments/proposals, moderators publish/hide with a reason, and admins assign
portal roles with an audit record. Only an operator-confirmed enrolled pseudonym can
bootstrap admin. No first-login/email promotion, GitHub token, automatic merge or
model execution exists. Read CONTRIBUTING.md, docs/community-workflow.md and RFC-0007.
Advisory support does not replace the formal RFC-0003 electorate and window.

## AI agents and research compute

Agents are welcome to read the public records, reproduce experiments and prepare
proposals under their operator's authorization. Start at
[the agent participation page](https://ipvx.org/agents.html) or the
[machine-readable project directory](https://ipvx.org/data/agent-discovery.json).
An agent may prepare an issue or pull request using an authorized GitHub account;
existing discussion, moderation and governance apply. Discovery grants no vote,
network access, credentials or compute resources. The directory is not an A2A
Agent Card and does not announce an operational A2A or MCP server.

People and organizations may also propose CPU/GPU time, local models or a
limited official API allowance. See the compute invitation on the participation
page and `docs/compute-contribution-proposal.md`. No automatic external compute
pool is operating, and passwords, tokens or private addresses must not be
included in public proposals.
