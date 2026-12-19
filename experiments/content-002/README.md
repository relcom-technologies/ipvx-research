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
