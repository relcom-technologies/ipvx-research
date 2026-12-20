# Two-port session exercise review

Supply only exercise.zip. Keep the first response and its build notes
before giving feedback. Use the original review.zip for this task.
Compare only a regular answer file, never run a submitted program.
In the unpacked review directory use Python 3.10 or later.

```sh
python3 -I -S -B check.py /path/to/answer.bin
```

Exit 0 means every record matched. Exit 1 reports unequal records,
including the first differing field for up to ten rows. Exit 2 means
a file, size or task identifier error. The 32 MiB limit applies to
each answer file. The identifier correlates files. It does not certify
authorship or that the supplier computed the answer independently.

All ranges in sources.json start at zero and exclude the end. Each
source has a separate range for each transit device. The observations
and decision counts exclude the controls at the end. Each control
copies an earlier prefix through a specified point, then presents
a refused local event. Its source is the index of the original event.
The controls are separate from the signed histories. For the two
repeat cases, the original successful event is also in the prefix.

Report protocol ambiguities separately. A match covers ordered local
transitions on the supplied events only. Caller verification, admission,
wire transmission, operation on hardware and independent implementation
each require their own evidence.
