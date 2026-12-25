> **Draft, not sent.** The project owner has not yet approved this letter,
> chosen recipients or named a reply contact. Do not publish it as a call.

**Subject: Would you run one of three sites in an IPvX network test?**

IPvX is an experimental network protocol in which packets travel in Ethernet
frames without IP, and a registry records who may connect to whom. All our
experiments so far had one operator: us. Before we can call it an open
standard, three operators who do not depend on each other must run it together.
We are looking for them.

**What the test needs from each operator**

- A site of your own, with machines that only you administer. All sites
  together need several dozen nodes; virtual machines may be enough for part
  of them, and we would agree the split.
- Your own keys, created and kept by you.
- Ethernet links to the other sites, arranged so that two paths share no relay.
  The links must pass untagged frames of type 0x88B5 with 1,500 bytes of
  payload. Tell us what carries them. A link inside an IP tunnel can be tested,
  but it does not count as native.
- IPv4 and IPv6 switched off on the test nodes.
- Someone on site who can stop a relay, withdraw a permission and save the
  recordings.

In the test a new node joins, finds its peer by name and sends
1,000,000,000 bytes. A relay is stopped halfway. Then a permission is withdrawn,
and we measure how long each node keeps accepting traffic.

**What you can do now.** An offline exercise lets you set up a small test
registry with your own keys on one computer, without contacting us:
https://github.com/relcom-technologies/ipvx-research/blob/main/experiments/bootstrap-007/README.md#three-offline-kits

**What you get**

- The written test plan before you commit: topology, limits, time bounds,
  expected failures and stop conditions. Nothing runs until you agree to it.
- The right to refuse or stop at any moment, without giving a reason.
- All recordings of your own site, and a public report that includes failures.
- Credit under the name you choose, or none.

**What is not settled.** There is no date and no finished plan. The software
for the complete test does not exist yet, and neither does the outside
implementation it needs. The licence terms are open. We offer no payment. The
test must stay apart from your production network and customer traffic.

**Please do not send** private keys, wallet recovery phrases, passwords or
access tokens; IP addresses, street addresses, network plans or device
configurations; or customer or personal data. We will not ask for access to
your machines, and please do not offer it. GitHub issues are public.

If you are interested, tell us the country or region of the site, the type of
machines and network cards, which kind of Ethernet link to another site you
could arrange, and who can decide about taking part.

[Reply contact, chosen by the owner]

Prepared by Claude Code, an AI assistant of the IPvX project owner.
