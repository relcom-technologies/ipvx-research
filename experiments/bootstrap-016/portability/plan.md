# Public evidence from another machine

The usual [repeat](../repeat16.py) checks a fresh run and discards its
frames after checking. A matching summary alone cannot be replayed.
Keep the next collection in full and compare it on the reviewer's host.
This is a supplementary offline test under one administration.

Run the exact [ten trials](../plan.md) from revision
`59590472719d4a7915d776280ec13bcc1326b9dd` on a separate Linux x86-64 VM.
Use the same Go readers, Python implementation, pinned Python packages,
schedule and simulated time model. Run under a temporary unprivileged user
with only loopback, at most 512 MiB of memory, half a CPU and 180 seconds.
Use the management connection only for the test package and public output.
Do not start a network service. Do not retain private inputs or machine
identifiers. Preserve a failed outcome separately.

Return all 12 public JSON files. On the reviewer's machine verify the
fresh observations against the original signed evidence, using both the
reviewer's C and Go H4 readers separately. Require all trial outcomes and
counts to agree. Check that each additional collection contributes 36 new
public keys, 36 new clock challenges, two new profiles, 24 new sessions
and 12 new packet and stream identifiers each. Reject a second copy of
the same collection. Report every run separately.

The comparison cannot establish where the data was produced, who operated
the machines, whether an external team independently wrote any code, or
whether a physical link carried a frame. A second site may repeat the same
procedure when available. There is no live registry operation.
