# CONTENT-004 · Stopping a load and withholding a stored page

## Procedure before measurement

Provide a reproducible browser integration test for an IPvX permission
change. Separate transport cancellation from what a tab can still
show. Test whether a disposable browsing context bound to one protected
scope can prevent reuse after withdrawal. This is a local experiment
with public data, independent of any vendor's browser integration.

Use a separate headless Chromium process with the sandbox enabled, an
empty temporary profile and no extensions. Use Playwright with a loopback
HTTP server, a fresh local capability on every case, test names under
`.invalid` mapped only to that server and all other DNS resolution
disabled in this process. No changes to system settings, existing
profiles or browser installations. Block page scripts and service workers.
Keep raw network logs and capabilities out of published evidence.

1. Reuse the [article](../content-001/page.html) and the initial and
   successor projections in the [STREAM-004](../stream-004/README.md)
   source 1, lane 0, DATA hold records. Verify their signatures, issuer,
   link to both opening contexts, registry roots and permissions. These
   are recorded events driving a new local fixture. No live chain,
   native delivery or fresh registry subscription is being tested.
2. Run four cases in order. With transport cancellation alone withdraw
   DATA. Then with context disposal withdraw DATA, withdraw ACK and
   finally retain both rights. Require authorization at the start of
   every case. Deliberately prime a **cacheable** legacy copy of the
   article even though the earlier lab used `no-store`. Keep an article
   open. Load the same URL again and record server hits. Navigate the
   second tab away and leave its history available.
3. In a third tab start a separate 40,961-byte test document. Serve
   20,480 bytes and pause. Wait for the browser to see the prefix.
   Apply the signed successor before permitting the remaining 20,481
   bytes. Withdrawals must close the response incomplete and cannot
   authorize another byte or a new protected response. Under unchanged
   rights require the entire body and the original article.
4. In the first case observe the already open page, history return
   and a new visit within the existing context after the server changes
   its verdict. Report any visible old copy as exposure, even with no
   new server request. In each guarded withdrawal discard the protected
   context, require all three original tabs closed, then try the article
   and the unfinished document in a clean context. Require refusal
   of both and no protected marker in either document.
5. Check GET paths and counts, status codes, browser content and context
   lifetimes. Record times from the local application of the signed
   event, without a real-time guarantee. Stop on the first discrepancy
   and retain any failed attempt before amending the procedure.

A browser integration must check authorization before restoring or
revealing a protected view. Closing the whole protected context here
avoids sharing state with other sites. This experiment cannot prove
pixel-level absence during the transition, erase saved copies or
establish behavior on a different browser. Device-level checks for
session restore, offline startup, native downloads, service workers,
previews and background snapshots remain necessary.
