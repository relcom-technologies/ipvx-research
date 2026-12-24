# CONTENT-002 · Browser client exercise

This is an experimental interface description. It grants no name,
scheme, registry, port number or TLS status. A device maker can use a
local function, IPC service or browser integration under its own control.
No particular browser, certificate store or online service is required.
Keep the browser-specific address format outside the IPvX wire protocol.

## Inputs

* Select the local network profile, namespace, registry and trust roots
  **before** navigation. The test uses the synthetic D2 installation in
  [STACK-013](../stack-013/README.md). Select the destination by checking
  its signed local name proof. Do not accept an address or key supplied
  in an HTTP header. For this exercise the resolved peer for `one.lab`
  is A and the requester is B. Use S as the relay.
* An authorized client may request one exact resource. The HTTP example
  accepts GET, the exact host `one.lab.invalid` without a port, and the
  path `/` without a query. An unguessable temporary local capability
  restricts the example to the test client. It has no standing in IPvX.
  An embedded client can call the equivalent local operation directly.
* Map the host to the eight ASCII bytes `one.lab/` (hex
  `6f6e652e6c61622f`). A test URL is never itself a DNS query, BCP
  address or transfer ID. Allocate a fresh nonzero 16-byte request ID.
  Do not reuse the previous request or answer on reload. Associate the
  pending request with this profile, proof, peer, resource and navigation.

## Request and return path

1. B sends the IPvX [STREAM-001](../stream-001/README.md) datagram
   (kind 1) with this ID and body. A accepts the authenticated datagram
   from the expected requester. Use the same ID in the response stream
   (kind 2). There are no HTTP headers or browser secrets on this path.
2. Check both endpoints and the route in the current snapshot. S checks
   forwarding permissions and packet lifetime both on arrival and before
   sending, including receipts. Each DATA or RECEIPT follows two authorized
   hops. Each delivered 128-byte chunk or shorter final chunk requires
   an authenticated receipt for that request and offset before the next.
3. At B, bind the first manifest to A and the outstanding request ID.
   Require a length between 1,024 and 8,192 bytes for this fixture.
   Enforce the manifest on every chunk. Verify whole-object SHA-256,
   then match the known [CONTENT-001](../content-001/README.md) document
   before displaying it. The expected length is 4,788 bytes. There are
   37 full chunks followed by 52 bytes. The local pin only protects this
   experiment. It does not define a publishing or trust model for the web.
4. Either release all bytes after success or return a failure with no
   content bytes from the transfer. Replace the old view on refusal.
   A client must distinguish a policy refusal from invalid evidence.
   Neither permits trying the same name through a public resolver.

## Acceptance examples for one tab

| Action | Native requests | Expected browser observation |
|---|---:|---|
| First GET | 1 | 200, exact HTML and three articles |
| Reload with conflict after chunk one | 1 | 409, refusal text, no article, no file |
| Reload with fresh D2 fixture | 1 | 200, same bytes and appearance, new ID |
| GET with host missing.lab.invalid | 0 | 404, no article |
| GET with path /other | 0 | 404, no article |
| Missing local capability | 0 | 403, no article |
| Another request while one is pending | 0 additional | 503, no second transfer |
| Malformed or mismatched response | At most 1 | 502, no article or retry |

Only the first five rows are live browser observations. The other rows
are local endpoint tests. HTTP status values are conventions of this
adapter. Keep explicit no-store responses. Do not claim a browser
security indicator, an origin relationship with another network using
the same spelling, or isolation of cookies or active content from this
experiment. A production integration would need separate origin, cache,
credential and permission rules across networks and changes of ownership.

## Evidence to compare

Keep each request ID with the corresponding decrypted request, manifest,
acknowledgements, browser status and body digest. Count native frames,
DNS requests, transport attempts and retries independently. Document
preinstalled state, each IP leg, how the registry and clock were obtained,
and how the browser was directed to the client. A cold-start claim also
needs evidence for those dependencies with no vendor endpoint available.
No private browser history, capabilities or raw browser network logs
belong in a public return.
