"""Export the standalone STREAM-018 handout and offline review from one revision."""
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PREFIX = "experiments/stream-018/"
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-001")]
import check18
import export_inputs as inputs
from kit import encode


def instructions(revision, digest, total):
    return f"""# STREAM-018 local clock exercise

Revision `{revision}`. The SHA-256 of `cases.json` including its final newline
is `{digest}`. Verify the unsigned inventory with `sha256sum -c SHA256SUMS.txt`.

Implement [the local contract](profile.md) using your own code. Each of the
{total} rows in `cases.json` is a separate history. The schema is
`STREAM-018/cases/1`. In order, decode each `bytes` field from lowercase
hexadecimal and feed the exact bytes to a fresh process, then close its
standard input. Capture the complete standard output and exit status.
Keep the replies to complete records even if the last record is truncated.
An empty history has no output. Never repair malformed input.

Fill `answer-template.json` and save it as `answers.json`. Submit only the
UTF-8 JSON file, at most {check18.LIMIT} bytes. Preserve `schema`
`STREAM-018/answers/1`, `cases_sha256` and every `id` in input order.
Set each `exit` to integer 0 or 1 and `bytes` to the exact output in
lowercase hexadecimal, with no separators or prefix. Use the empty string
for no output. Include no extra fields, duplicate keys or private data.

Save and hash your first answers before consulting project answers or
implementations. Keep retries separate. This exercise has a separate
result and leaves the nine earlier INTEROP comparisons unchanged.
""".encode()


def reviewer(revision, digest):
    return f"""# STREAM-018 offline review

Revision `{revision}`. Keep this archive separate from the participant's
input archive. Record the SHA-256 of the first answers before comparison.
Compare only JSON data. Never run submitted programs. Keep retries separate.

Unpack the review in an empty directory next to `stream-018-inputs.zip`
and `answers.json`. Run the following from the review directory.

```sh
sha256sum -c SHA256SUMS.txt
sha256sum ../stream-018-inputs.zip
```

Stop on an inventory error or if the input archive SHA-256 differs from
`{digest}`. The unsigned inventory detects byte changes. `review.json`
records the revision, input archive digest, case and answer digests and count.
Use Python 3.13 with its standard library offline.

```sh
python3 -I -S -B check18.py ../answers.json
```

Exit 0 means every history matched. Exit 1 reports differing IDs in `failed`.
For each, `first_difference` gives the first differing, missing or extra
56-byte reply, numbered from one, or zero for an exit-only difference.
Exit 2 indicates invalid data or usage. Preserve the report and the original
submission. A match establishes agreement on these bytes only. Authorship,
timing, independent implementation and release approval need separate evidence.
""".encode()


def package(revision, read):
    """Use a fixed allowlist. Neither ZIP contains a responder or a generator."""
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("invalid revision")
    raw = read(PREFIX+"cases.json")
    expected = read(PREFIX+"expected.json")
    total = check18.verify(raw, expected, expected)["total"]
    digest = sha256(raw).hexdigest()
    template = dict(schema=check18.ANSWERS, cases_sha256=digest,
                    answers=[dict(id=name, exit=None, bytes="") for name in check18.cases(raw)])
    handout = inputs.archive({
        "START.md": instructions(revision, digest, total),
        "profile.md": read(PREFIX+"profile.md"),
        "cases.json": raw,
        "answer-template.json": encode(template),
    })
    handout_digest = sha256(handout).hexdigest()
    review = inputs.archive({
        "START.md": reviewer(revision, handout_digest),
        "cases.json": raw,
        "expected.json": expected,
        "check18.py": read(PREFIX+"check18.py"),
        "review.json": encode(dict(schema=check18.REVIEW, revision=revision, total=total,
                                   inputs_sha256=handout_digest, cases_sha256=digest,
                                   expected_sha256=sha256(expected).hexdigest())),
    })
    return handout, review


def build():
    revision, read = inputs.snapshot()
    for program in ("export18.py", "check18.py"):
        if read(PREFIX+program) != (HERE/program).read_bytes():
            raise ValueError("use the programs from the selected commit")
    return package(revision, read)


def main(argv):
    if len(argv) != 3:
        sys.exit("usage: export18.py NEW_INPUTS.zip NEW_REVIEW.zip")
    try:
        first, second = map(Path, argv[1:])
        if first.resolve() == second.resolve() or any(os.path.lexists(p) for p in (first, second)):
            raise ValueError("choose two distinct new files")
        handout, review = build()
        inputs.write_new(first, handout)
        inputs.write_new(second, review)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit("STREAM-018 export failed: "+str(err))


if __name__ == "__main__":
    main(sys.argv)
