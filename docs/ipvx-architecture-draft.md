# Preparing the first IPvX Internet-Draft

[Readable English text](../rfc/draft-ipvx-architecture-00.txt) ·
[RFCXML source](../rfc/draft-ipvx-architecture-00.xml) ·
[Acceptance exercise](ipvx-roadmap.md#acceptance-exercise)

This is the project's **pre-submission** copy dated 20 December 2026.
The working name is `draft-ipvx-architecture-00`. The intended category is
Experimental. No IETF submission, review, consensus or RFC number is claimed.
The seven project proposals in [rfc](../rfc/) retain their project numbers.
The experimental profile name BCP 0.2 is unrelated to the IETF Best Current
Practice series.

The architecture covers identity, transit and connection policies,
state validation and a worked A–R–B exchange. It distinguishes the current
registry dependency on IP from the proposed native bootstrap. A device
implementer still needs a versioned protocol specification, encodings,
failure precedence, limits, upgrade rules, test vectors and a rights policy.
The project should publish changes to those documents independently of the
choice of one test chain, browser, client library or service provider.

## Reproduce the text

Edit the XML first. With xml2rfc 3.35.0 installed, run the following command
from the repository root. The references are embedded for offline formatting.

```sh
xml2rfc --v3 --no-network --date 2026-12-20 --text rfc/draft-ipvx-architecture-00.xml
git diff --exit-code -- rfc/draft-ipvx-architecture-00.txt
```

For a new revision, retain the previous text and XML and update both the
document name and the date. Give readers an explicit revision history.
The reference links in this working copy pin the project inputs before
preparation. Technical review should compare the example with the
[profile](proposals/bcp-0.2/README.md), [wire description](proposals/bcp-0.2/wire-format.json),
[implementation notes](proposals/bcp-0.2-implementation-notes.md)
and [light client proposal](proposals/bcp-0.2-light-client/README.md).

## Before an external submission

1. Confirm the individual editors, affiliations, addresses and their consent.
   The organization field currently identifies the project. It does not
   assign personal authorship.
2. Review rights, disclosures and the current submission boilerplate.
   The working copy deliberately uses `ipr="none"` and makes no representation
   on behalf of an editor. Resolve these items before submitting.
3. Reconcile any profile differences found by implementers, get human review
   of the AI-assisted text and check the intended status, name and formatting
   against the [IETF author guidance](https://authors.ietf.org/en/submitting-your-internet-draft).
4. Treat publication on ipvx.org and
   [submission to the IETF](https://www.ietf.org/participate/ids/) as separate
   decisions. Link to a Datatracker entry only after a real submission.
   [RFC status](https://www.ietf.org/process/rfcs/) is determined by the
   applicable review process.
