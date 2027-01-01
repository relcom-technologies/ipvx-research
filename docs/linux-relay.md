# IPvX through a Linux router with a local registry

[Русский](linux-relay-ru.md) · [Experiments](https://ipvx.org/experiments.en.html#linux-relay) · [Measurements](../data/linux-relay.json)

**1 January 2027 · One operator.** R20 carried data across a cable between two Macs. R21 and R22 tested how forwarding changes when transit is unavailable or permissions are withdrawn. Both later trials ran on one computer with synthetic Agent Link messages. No public blockchain, partner systems or external transactions were involved.

## R20 · One physical link · HX-0794

Mac 1 hosted endpoint A and a Linux VM running router R. A reached R over virtual Ethernet. R reached light client B on Mac 2 over a USB-C cable using USB NCM. Two validators on the first Mac signed the registration and permission blocks. Before HELLO on the second link, B verified a 1,783-byte proof. The two validator keys were under common control.

Two 568-byte DATA packets arrived in each direction. All four network receipts were verified. The total payload was 4 × 568 = 2,272 bytes. After the diagnostic phase, Mac 1 recorded 40 frames on the cable. These comprised 13 BCP frames, including the four DATA and four RECEIPT frames, three registry frames, five coordination frames and 19 setup and reconciliation frames. This capture contained no IPv4, IPv6 or ARP.

The signed reports agreed. The operator confirmed that the final values matched and both Macs restored automatic network settings. A byte-for-byte comparison of both complete cable captures remains open.

## R21 · A separate router process · HX-0795, HX-0796

One Linux ARM64 VM ran the router without administrator privileges. Both Ethernet links were virtual. The endpoints recorded their sends and receives. Two separate packet sockets observed the router's ports. The six runs covered each mode twice, with A and B taking turns sending the first HELLO.

## R22 · Three isolated network namespaces · HX-0797

The same router executables built for R21 ran with UID 65534 in a new setting. The SHA-256 digest for each target matched the corresponding R21 build. Three temporary Docker containers shared one ARM64 Linux kernel. Two virtual Ethernet pairs connected A to R and R to B. The applications ran on the Mac and each used a separate Linux adapter over a local pipe. The test links carried Ethernet frames without IP.

Each build completed six runs with fresh test keys. ARM64 ran natively. The amd64 executable ran through a compatibility layer on the same Mac. No physical x86-64 machine was tested. Four port observers captured frames separately from the applications. Frame bytes and order matched in each direction, including the checks at the withdrawal boundary. No capture drops or port errors were reported.

Two preliminary attempts are excluded. In the first, the adapter expected a unicast destination for a broadcast HELLO. In the second, the checker assumed that reads of concurrent receipts in opposite directions shared a single order. The corrected checks preserve order within each direction and verify the withdrawal boundary separately.

## Per-run outcomes for R21 and R22

A signed 446-byte request and a signed 502-byte application reply travel in separate DATA packets. A network RECEIPT confirms delivery of a packet. It does not substitute for the application reply. Each row describes **one run**. Each frame crossing a link counts once, even when both ends record it.

| Mode | Blocks | DATA delivered | RECEIPT verified | Requests stopped | Replies stopped after H3 | Link transmissions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| L | 2 | 4 | 4 | 0 | 0 | 48 |
| D | 2 | 0 | 0 | 2 | 0 | 32 |
| W | 3 | 2 | 2 | 0 | 2 | 51 |

- **L, forwarding enabled.** Two requests and two replies arrived.
- **D, forwarding disabled.** R stopped the two requests. No application replies were generated.
- **W, withdrawal.** Both requests arrived. The endpoints prepared replies while H2 was active. H3 revoked **both** A → B and B → A, as clarified in HX-0796. R had processed H3 before the delayed replies reached it and stopped both. The test did not measure how long a withdrawal takes to propagate.

R21 recorded 262 link transmissions. R22 recorded 262 per build, 524 across 12 accepted runs, including control traffic. The public JSON supports arithmetic checks. Raw records remain private. To check the reports in a repository checkout, run `python3 -m unittest discover -s scripts -p 'test_linux_relay.py'`.

**Still open.** NET-003 requires three physical machines and two direct cables. These results do not establish independent operation, interoperability between independent implementations or performance on physical x86-64 hardware.
