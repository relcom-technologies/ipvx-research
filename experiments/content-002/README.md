# CONTENT-002 · Browser navigation to a private IPvX name

## Predeclared test

Can a **real top-level HTTP navigation** start a fresh IPvX exchange,
display only the verified result and replace a previously successful
document on refusal? [CONTENT-001](../content-001/README.md) opened an
already received local file. Here the network run has to begin **after**
a browser request. No Playwright interception, canned browser responses,
file URLs, preloaded HTML, system DNS changes or public servers.

Use an isolated temporary Chromium profile per port worker. Map the
test hosts under `*.lab.invalid` to a single ephemeral loopback listener
inside the test browser's host rules. Fail other lookups locally. Disable
proxy discovery, background networking, page scripts and service workers.
Require an ephemeral header from the dedicated browser context and an
exact host, method and path. Never expose a general proxy. Ignore the
favicon for counting primary navigations. Use HTTP only on local loopback.
No public names, user browser state, installed certificates or VPN.

For each worker (Python, then Go), use the same tab throughout.

1. Navigate to `http://one.lab.invalid/`. Accept only `one.lab/` as the
   mapped IPvX resource. Generate a new nonzero 128-bit ID at the
   listener after receiving the request. Pass that ID and resource
   through the one-case runner to B. B checks its provisioned local
   name and sends the encrypted request to A via S. Expect the
   CONTENT-001 **page** trace, 164 frames. Verify the response and
   packet trace before sending the received 4,788 bytes as HTML (200).
2. Reload the same URL with the **cut** fault after the first chunk.
   Require a new ID, a 17-frame capture, no output file and an explicit
   HTTP 409 plain-text refusal in the same tab. No old article, no
   incomplete HTML and no second attempt.
3. Reload once more with **fresh fixture state** and expect 200, a
   third ID and a new 164-frame page capture. This is a new installation
   of synthetic D2. It does not repair or undo the prior conflict.
4. An unknown name and a different path must each yield 404 without
   starting any IPvX exchange. Check browser-observed body hashes,
   no-store responses, visible heading and three articles only on success,
   equal full-page screenshots at 1200×900 before and after the fault,
   and no request diversion or unexpected subresources. Compare results
   against a browser network log for DNS transactions for test names.
   Keep the raw browser log and ephemeral header out of public evidence.

Use the same private Docker engine and restrictions as
[STACK-013](../stack-013/README.md). One disposable Linux ARM64 container
per eligible request. Use the same public fixture keys, C decoder,
synthetic clock and IPvX paths as CONTENT-001. Match every request ID in
the browser exchange to the encrypted datagram found by offline replay.
Keep reports, progress records, captures and permitted HTML. Independently
check the recorded packets in Go under the same operator. Stop on any
unexpected outcome and preserve the first result before any revised run.

The local HTTP boundary uses IP. The native portion of the experiment
begins with B and ends with its verified response. No HTTPS identity,
browser-native scheme, bootstrap of a live registry, system-wide absence
of DNS, independent network or general web compatibility is claimed.
The mapping and error response are experimental. No other browser or
installed application is modified.

## Result on 2026-12-19 UTC

The [procedure](https://github.com/relcom-technologies/ipvx-research/tree/13ea51175b6a8a53408280a88558991518eff20e/experiments/content-002)
preceded the [run](https://github.com/relcom-technologies/ipvx-research/tree/c648b5852c8b34e36c4dcecbefe961e538a3333e/experiments/content-002).
Both first series finished in Chrome 159.0.8154.108 with Playwright 1.56.1
and Node 22.20.0. The browser issued HTTP over loopback via a test-only
host mapping. The [listener](endpoint.mjs) started the [client](dispatch.py)
on each eligible request. The client passed the requested name and ID
to B and [verified the capture](check_one.py) and result before supplying
any bytes to the listener. There was no Playwright response substitution.
The [browser interface exercise](port.md) describes the client boundary.

| Action per worker | HTTP result | Articles | IPvX frames | Captured Ethernet bytes |
|---|---:|---:|---:|---:|
| First load | 200 | 3 | 164 | 177,256 |
| Reload with conflict | 409 | 0 | 17 | 11,758 |
| Reload with new fixture | 200 | 3 | 164 | 177,256 |
| Unknown host | 404 | 0 | 0 | 0 |
| Unsupported path | 404 | 0 | 0 | 0 |

The [Python](evidence/python/browser.json) and [Go](evidence/go/browser.json)
labels refer to the permission worker. Each report sits beside three
directories containing the matching PCAP, supervisor result, progress
record and any complete page. All six request IDs were different and
matched the decrypted datagrams. The four complete documents matched the
original byte for byte. All four full-page PNGs were identical to the
[saved screenshot](evidence/page.png) and the original CONTENT-001
desktop render. The interrupted response contained only 46 bytes of
error text. Both tabs replaced the document after the failed reload.
The follow-up success used a new container with freshly provisioned
state. No durable conflict was cleared.

The [first](evidence/python/net-counts.json) and [second](evidence/go/net-counts.json)
browser logs showed five TCP connection attempts each, all to loopback,
and zero DNS transaction events. A separate [post-run count](net_counts.py)
also found five and four UDP connect events respectively, all for port
443, and zero UDP send events. A socket connect event by itself does not
establish that a packet was transmitted. These are browser counters.
There was no host-wide packet capture or independent verification of
browser internals. The private network logs may contain temporary local
capabilities and are excluded. The exported counters and screenshot
are observations. Packet replay can check the IPvX leg, not reconstruct
the browser's network log or authenticate the author's account.

This single operator used the same Python endpoints, relay, synthetic D2
registry and clock as the preceding test. The browser address is valid
only in the disposable profile with the listener running. There is no
installed protocol handler or public name allocation. Production navigation,
origin isolation and a real registry cold start without DNS remain open.

## Offline replay

Run from the root with Python 3.13 and the
[STACK-013 dependencies](../stack-013/README.md#offline-verification).
Use Node 22 and Go as in the other local experiments. These checks do
not start a browser, a listener or a container.

```sh
set -eu
lab=experiments/content-002
python3 -I -B "$lab/replay_browser.py"
python3 -B -m unittest discover -s "$lab" -v
node --test "$lab/test_endpoint.mjs"
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -count=1 -run '^TestEthernetNavigationReplay$' .)
```

## Fresh trial on an isolated local test machine

Prepare the local image and variables through the build step in
[STACK-013](../stack-013/README.md#reproduction-on-a-disposable-local-docker-engine).
The selected Docker context must use a local Unix socket. Leave environment
overrides for the Docker host and context unset. Use a private directory
for results, an installed Chrome executable and a local Playwright 1.56.1
package accessible to Node. Set `CHROME` to the executable and, if needed,
`NODE_PATH` to the directory containing the package. Alternatively use
the Chromium installed for that Playwright build. Keep the browser sandbox
enabled. The browser and listener run on the host. Each container has
no network, host mounts or production data. Six invocations are expected.

```bash
set -euo pipefail
umask 077
lab=experiments/content-002
node "$lab/navigate.mjs" "$out/navigation" "$image"
python3 -I -B "$lab/replay_browser.py" "$out/navigation/evidence"
for w in python go; do
  python3 -I -S -B "$lab/net_counts.py" "$out/navigation/$w.private.json"
  cmp "$out/navigation/$w-first.png" "$out/navigation/$w-reopened.png"
done
shasum -a 256 "$b/portlab"
```

Never publish the raw run directory. Keep only the reviewed evidence
subset. Verify the Go port hash against the local build. Compare PNGs on
the same host, as fonts and browser versions vary. Use a fresh directory
for each attempt. A failed trial must be reviewed before any new run.
