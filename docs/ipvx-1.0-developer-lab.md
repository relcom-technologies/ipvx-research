# IPvX Developer Lab

[Русский](ipvx-1.0-developer-lab-ru.md) · [IPvX 1.0 acceptance criteria](ipvx-1.0-milestones.md)

The lab gives developers an implementation to inspect, reproduce and use as a reference for compatible software. The user goal is one installable IPvX Node package with a graphical interface. The IPvX SDK connects applications to the local service. Developers retain access to source code, verification commands and message formats.

## Acceptance order

| Step | User deliverable | Exit condition |
|---|---|---|
| LAB-000 | Site section in Russian, English, German and Spanish | First run, cases, evidence and limits work on mobile and desktop. Replay and code execution are clearly distinguished |
| NODE-001 | First exchange over two paths | A message and file arrive. A retry uses S when R stops. Late delivery is recognized |
| NODE-002 | Local service with a durable queue | After client exit and service restart, the saved offset and every file byte match |
| NODE-003 | Path choice after receipt loss | With two fresh announcements verify first-hop change, retry refusal, bounded attempts and separate stored and confirmed offsets |
| NODE-004 | Single package, initially targeting macOS | Install, check, update and remove on a clean system without installing dependencies by hand. Verify signing and platform approval before general distribution |
| NODE-005 | Control panel | Node status, identity, neighbors, routes, applications, transfers and lab are available without a terminal. Refusals include a reason |
| NODE-006 | Identity and application rights | Key creation, address confirmation and authorization have distinct states. Test stale grants, revocation and key rotation separately |
| NODE-007 | Network interfaces | Reproduce an exchange between devices and identify the actual carrier. A direct Ethernet requirement excludes IP fallback |
| NODE-008 | SDK and application interface | Third-party software sends a request, distinguishes receipt and result, resumes and handles revocation |
| NODE-009 | Router mode | Transit requires explicit activation. Permitted traffic passes. Applied revocation stops further forwarding within its scope |
| NODE-010 | Interoperability suite | Another developer reproduces an exchange from public materials and records the version, discrepancies and independent evidence |

## Releases

0.1 Developer Preview covers LAB-000 and NODE-001–003. Review existing observations in order, correct discrepancies and reproduce the distributed kit after download. 0.2 Desktop Preview requires NODE-004 and NODE-005. The next releases cover identity (0.3), devices (0.4), libraries (0.5), routing (0.6) and interoperability (0.7). A lab version does not confer acceptance of the network standard.

## Verification rules

Publish verified code with digests, setup and removal instructions, expected and observed outcomes, discrepancies and limits. Keep personal information, keys and private traces out of releases. Track each step separately from the plan.

The browser demonstrates verified events. A local trial runs processes on one computer with a fixture registry. A network trial identifies participants, carrier, authorization source and capture points. Check the price request, lost receipt and revocation separately. A retry must not cause a second recorded result at the supplier.

IPvX 1.0 still requires the live registry test, independent implementations, three operators and operation without Relcom under the full acceptance program.
