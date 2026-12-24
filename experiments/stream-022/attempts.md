# STREAM-022 · Interruption during offline verification

On 2026-12-20 UTC the first eight containers completed in the
[declared order](plan.md). The first seven offline verifications ran
under Python 3.13.1 with the BCP lock. The old path to that local
interpreter disappeared during temporary storage cleanup. The shell
stopped with exit 127 before starting the eighth offline reader. It
had already closed the second billion-byte control archive. Its SHA-256
is `3b3c07c6a36e2d0bb344af73550a4689f6d6f4f6dd44535a5b3b5fd78232ee7a`.

The same reader verified those retained bytes with local Python 3.13.1,
cryptography 50.0.2, cffi 2.1.1 and pycparser 3.12. The empty redirected
output was a shell artifact. There was no replacement capture. Resume
only the remaining four large fault cases with the same container,
worker and trial code at `aefe78bf590f1ffa2d63dc880d275cf16c2b1441`.
Use a single scratch directory and check host disk capacity before
each new capture.
