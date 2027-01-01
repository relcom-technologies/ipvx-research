# Two Macs over USB-C without IP · Auto 4

[Русский](node-004-usb-ru.md) · [Experiment](https://ipvx.org/experiments.en.html#node-004-usb) · [Measurements (JSON)](../data/node-004-usb.json)

**1 January 2027 · One physical link.** For the first time in this two-Mac series, each computer received 512 bytes of test data over IPvX and verified a signed receipt for its own 512-byte message. The two Macs exchanged 1,024 application bytes in total.

## What crossed the cable

The Macs were direct neighbours. USB NCM carried Ethernet frames over a single USB-C cable. Neither a router nor an IP tunnel was involved. After a control run with IP enabled, Auto 4 disabled IPv4 and IPv6 on the two cable interfaces. The endpoints agreed on the measurement window, exchanged their public cards automatically and waited for the operator to compare the pairing codes. One setup confirmation was repeated. Each direction carried exactly one DATA frame.

Mac 2 opened the session. Mac 1 recorded the following eight IPvX frames with EtherType `0x88B5`. The time column measures elapsed microseconds on Mac 1 from HELLO. Frame sizes include protocol overhead. The 869,644 µs interval includes session setup and both transfers and cannot be used as a round-trip or throughput benchmark.

| Elapsed µs | From | To | Frame | Captured bytes |
|---:|---|---|---|---:|
| 0 | Mac 2 | Mac 1 | HELLO | 282 |
| 23905 | Mac 1 | Mac 2 | CHALLENGE | 402 |
| 45603 | Mac 2 | Mac 1 | CONFIRM | 402 |
| 768049 | Mac 1 | Mac 2 | ROUTE | 398 |
| 800220 | Mac 2 | Mac 1 | DATA | 1386 |
| 827673 | Mac 1 | Mac 2 | RECEIPT | 1044 |
| 846938 | Mac 1 | Mac 2 | DATA | 1386 |
| 869644 | Mac 2 | Mac 1 | RECEIPT | 1044 |

## Evidence and limits

- Each Mac received all 80 peer probes during the IP-free diagnostic window. Of these, 79 echoed the receiver's run label. Mac 2's separate interface counters showed 79 inbound and 80 outbound frames. The reason for the counter difference is unresolved. Neither count establishes a lost DATA frame. Both ends reported zero background IPv4, IPv6 or ARP frames during the window.
- Both apps verified four inbound IPvX frames. The two sets of diagnostic labels and all 64 characters of the final digest matched across the terminal outputs. Both Macs confirmed restoration of DHCP and automatic IPv6.
- An offline check of Mac 1's capture verified 17 distinct signatures across setup and exchange, and bound each RECEIPT to its DATA. Mac 2 supplied the terminal result. A full comparison still requires the original setup and session captures, event log and summary from both Macs. These records remain private.

One operator ran the same implementation on both machines with local test permissions. The trial did not cover a live registry, independent implementations or forwarding over two physical links through a separate router. NET-003 remains open. This measurement does not complete the NODE-004 or NODE-007 developer milestones.
