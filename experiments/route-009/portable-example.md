# ROUTE-009 · Offline C and Zig example for two ports

Use this optional example **after** preserving your own implementation,
first result and build note. Keep the original signed task and reviewer
separate. No signing keys, account, network access or Relcom service is
needed for the build and replay. No board firmware is supplied.

## Preparation

Use Bash, Python 3.13, Node.js 22 and Zig 0.14.1. Make these available
before going offline. Either set ZIG to the full executable path or
provide zig on PATH. The optional Python wheel lock covers macOS and
Linux on ARM64 and x86-64. In an activated virtual environment with
the wheels in WHEELS, use these commands at the extracted example root.

```sh
set -eu
lab=experiments/route-009
python3 -m pip install --no-index --find-links "$WHEELS" --only-binary=:all: --no-deps --require-hashes -r "$lab/portable-toolchain.lock"
ZIG=$(python3 -IB -c 'from pathlib import Path; import ziglang; print(Path(ziglang.__file__).with_name("zig"))')
export ZIG
```

Check the outer archive digests against separately supplied values.
Extract the supplier package to an empty directory and set SUPPLIER
to its absolute path. Read its clarifications. The entire signed
exercise, including its text and configuration, is needed. Use trusted
local builds only. The loaders do not isolate untrusted executables.

## WebAssembly

Run from the extracted example root in one shell. Preserve the printed
output directory. Two separate caches and builds check reproducibility.
The controls use copies. The first replay reads only original events.
The second inserts two edited records before each original frame and
requires both refusals to preserve the observer and output bytes.

```sh
set -eu
lab=experiments/route-009
out=$(mktemp -d)
echo "$out"
python3 -ISB -m zipfile -e "$SUPPLIER/exercise.zip" "$out/task"
for build in first second; do
  ZIG_GLOBAL_CACHE_DIR="$out/$build-global" ZIG_LOCAL_CACHE_DIR="$out/$build-local" \
    bash "$lab/portable_build.sh" "$out/task" "$out/$build"
done
cmp "$out/first/observer.wasm" "$out/second/observer.wasm"
node "$lab/portable_controls.mjs" "$out/first/observer.wasm" "$out/task/task.bin"
node "$lab/portable_run.mjs" "$out/first/observer.wasm" "$out/task/task.bin" "$out/module" > "$out/module.json"
cat "$out/module.json"
```

Now extract the separate reviewer package and set REVIEWER to its
absolute path. Review the comparison script before running it. Check
both completed files independently. Preserve the first difference,
including the section, node and row where known, before changing code.

```sh
python3 -ISB -m zipfile -e "$REVIEWER/review.zip" "$out/review"
for file in answer retry; do
  python3 -ISB "$out/review/check.py" "$out/module/$file.bin"
done
```

## Optional CPU emulation

Add Unicorn 2.1.4 and pyelftools 0.32 to the Python environment.
Use a host that supports local emulation. Keep the same shell and
directories. First compare the identifier and first 97 complete rows.
Only then process every section. These runs use original records only.

```sh
bash "$lab/portable_cpu_build.sh" "$out/task" "$out/elf"
head -c 19529 "$out/review/expected.bin" > "$out/prefix.bin"
for sections in 1 41; do
  for target in armv7m-none-eabi riscv32-none-elf aarch64-none-elf; do
    dest="$out/$target-$sections"
    python3 -IB "$lab/portable_cpu.py" "$out/elf" "$out/task/task.bin" "$dest" "$target" "$sections" > "$dest.json"
    if [ "$sections" = 1 ]; then
      cmp "$out/prefix.bin" "$dest/answer.bin"
    else
      python3 -ISB "$out/review/check.py" "$dest/answer.bin"
    fi
  done
done
```

## Scope

The loader pins the full task. The guest reconstructs each registry
checkpoint and verifies the signed events. Process one call at a time
and reset between local histories. The policy is fixed at build time.
Run new work in fresh directories. The linear memory limit excludes
the host and compiled code. The deepest observed changed stack byte
is a lower bound only. This exercise cannot establish live admission,
hardware timing, resource bounds on other inputs or conformance to a
released standard. Rebuilding this example uses the same implementation.
