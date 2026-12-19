# Local reference implementations for the two-port exercise

This optional source bundle is for reproduction after a supplier
has returned its first answer. Give suppliers only exercise.zip for
a specification-only attempt. Keep the matching review.zip separate.

Use three sibling folders named task, review and examples. Unpack
exercise.zip into task and review.zip into review. In examples use
a C99 compiler, Rust and Python 3.10 or later with its standard library.

```sh
set -eu
lab=experiments/route-009
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/link.c" "$lab/link_answer.c" "$lab/attempt.c" experiments/wire-001/ipvx.c -o answer
./answer < ../task/task.bin > c.bin
python3 -I -S -B ../review/check.py c.bin
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/link.c" "$lab/test_links.c" "$lab/attempt.c" experiments/wire-001/ipvx.c -o unit
./unit
rustc --edition 2021 -D warnings "$lab/link_answer.rs" -o rust
./rust < ../task/task.bin > rust.bin
cmp c.bin rust.bin
```

The embedded interface consumes already checked events. Only the host
adapter uses standard input and output. Refer to the observations for
the scope of each measurement. The Go comparison uses the full project.
The source hashes in this bundle identify the files exactly. This
research package makes no licensing or conformance decision.
