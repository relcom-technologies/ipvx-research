# ROUTE-009 · Two checks per signed frame

Use the original signed exercise with identifier
`be68dc5ec6cb9613d1a3553e73ddbc054a57f93d11e3f6294d7a02b712d0467b`.
Validate that identifier as specified in START.md. Keep the original
task and your first answer unchanged. No project code or service is
needed. Run locally without sending frames.

Process every history as in the original exercise. For each frame, do
the following **before** processing the original. Skip boots.

1. Find the row in edits.csv. Section, local event and global answer
   indices start at zero and include boots when counting events. Node
   is the NFT. Verify record_sha256 over the full original record from
   its first time byte through the end of the Ethernet frame.
2. On a private copy XOR the byte at signature_offset with 1. This is
   the final octet of the outer signature. Require public verification
   to fail. Save the outcome and discard the copy.
3. On a fresh copy XOR only the byte at link_offset with 1. Require a
   link identity or direction error. The port is byte 5. For outgoing
   HELLO, the registered source address ends at byte 19. Broadcast
   does not distinguish the sender's ports. All offsets are zero-based
   from the same first time byte.
4. Neither copy may install evidence, advance a counter or change a
   device port or the answer buffer. Diagnostic counters are separate.
   Process the original once and append its ordinary answer row, even
   when a valid old reply or session is refused by the device.

Report totals by kind (1 through 6), the first discrepancy with section,
node and local index, and how you checked unchanged state. Expect 3,853
signature refusals, 3,623 port refusals and 230 source address refusals.
The 3,989 original answer rows must be identical to your first result.
A reviewer should compare both answers separately. Preserve discrepancies
before another run. This supplement covers two edits per observed frame.
It does not cover every invalid field or establish conformance.
