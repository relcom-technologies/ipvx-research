# Compare a component answer locally

Freeze the implementation and retain its first results before
opening this package. Use your own trusted copy of this reviewer.
Put the four regular answer files alone in a new directory.
Use a static directory, with no links or concurrent writes.

```sh
python3 -ISB window_review.py /path/to/answers
```

The Python standard library is sufficient. The comparison reads
at most 1 MiB plus one byte per case, checks SHA-256 of the entire
file and prints one boolean per case. Successful exit requires all
four matches. A trailing newline changes the digest. Missing,
additional, empty, oversized and linked inputs are refused. No
program from the answer directory is executed.

The reference describes 3,075 normalized events for one placement.
A match supports equality of the submitted normalized answers only.
It cannot attest authorship, actual execution, signing checks,
physical resources or network interoperability. Keep any mismatches
and proposed fixes alongside the original revision.
