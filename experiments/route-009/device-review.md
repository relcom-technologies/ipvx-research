# ROUTE-009 device exercise review

Give the implementer only exercise.zip. Keep their first response, source
revision and environment description. Compare the returned file as data
with Python 3.10 or later using the matching review.zip.

```sh
python3 -I -S -B check.py /path/to/answer.bin
```

The program reports the exercise identifier, digest of the submitted bytes,
match count and first ten mismatching row indices. Exit 0 means every result
and all four post-operation slots match. Exit 1 indicates content differences.
Exit 2 indicates a file, size or exercise identification error.

The initial examples cover both roles and multiple ports. Subsequent ranges in
sources.json use zero-based indices with an exclusive end. The report digests
identify the five ROUTE-008 records. The operations were observed during
verified handshake replay in ROUTE-009. Repeated checks are legal. Each new
local process starts with a reset. This comparison covers only pending state.
External authorship, an independent network and on-device execution require
separate evidence.
