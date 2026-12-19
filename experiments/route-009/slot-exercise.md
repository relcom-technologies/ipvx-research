# IPvX ROUTE-009 · Offline endpoint exercise 1

Implement the local decision for one application block while the route
is absent. Work from this description only. Use any language. This is
a proposal for review, not a normative IPvX profile. This exercise
does not issue network traffic. It consumes outcomes from an already
trusted local clock, grant check and route selector. It does not implement
those services. A real endpoint must still validate the current route
and permission together under its state lock when it starts the send.

## Input and output

Read ASCII lines from standard input. Each line is a separate trial.
Start with an empty slot and no active send. The line contains

```text
origin deadline_us time_us operation time_us operation ...
```

Fields have one space between them and an LF terminator. Origin is
1 or 2. Times are unsigned decimal microseconds from 0 to 10,000,000,
nondecreasing within a line. Each line has 1 to 12 operations. The
first is O and its deadline is 1 to 250,000 µs after it. Inputs
are well formed. Process in written order even at equal times.
The endpoint uses one volatile waiting slot. A started send remains
active to the end of the line. There is no completion or retry input.
On each operation produce one ASCII token. Output one line per input
line, with a single space between tokens and LF at the end. No headings.

## Operations

* O offers a fresh 32-byte message ID followed by a 208-byte body.
  The source clock and permission are valid but no route is available.
  Store the request with its deadline and output WAIT.
* B attempts to offer a different block. This occurs only if a block
  is waiting or a send is active. Reject with BUSY and preserve the
  original bytes, deadline and status.
* C cancels a waiting request. Output CANCEL and clear its slot.
  When nothing is waiting output EMPTY. A started send is unaffected.
* All other operations wake the waiting request. With no waiting request
  output EMPTY immediately. Otherwise apply the following rules in order.

1. U signals an untrusted clock. Discard with CLOCK.
2. With a trusted clock, if time_us >= deadline_us discard with EXPIRED.
3. D indicates the current permission has been withdrawn. H indicates
   a newer snapshot with unchanged permission. Discard with POLICY for
   either. In this candidate any snapshot change ends the wait.
4. N indicates a current grant and no eligible route. Output WAIT and
   preserve the original bytes and deadline.
5. R indicates a current grant and a fully authorized fresh route.
   Clear the waiting slot and start exactly one send with the original
   bytes. Output SEND- followed directly by all 240 bytes as lowercase
   hexadecimal, 480 digits. Remain active.

Discarding a request clears the slot. There is no automatic resubmission.
Every operation other than U uses a trusted clock. A later R must never
restart a discarded or started block. Do not retry on a notification.

## Bytes

For O use block index k = 11. For B use k = 12. The exercise uses
synthetic message IDs. They need no cryptographic library. The byte at
zero-based position i in the ID is (i + 32*origin + k) mod 256.
The byte at position i in the body is (i + 17*origin + 11*k) mod 251.
Index i starts at zero separately for each field. Include leading
zeroes in the output. Do not append a checksum or print diagnostics
to standard output.

## Handoff

Use cases.txt as input. Preserve the first answer and its SHA-256,
source revision, compiler version, target and actual limitations.
Freeze the answer before inspecting the reviewer material. Return
only data and a description through the agreed review channel.
This exercise grants no authority to deploy, access a registry
or operate on another person's equipment.
