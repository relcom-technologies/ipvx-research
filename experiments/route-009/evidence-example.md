# ROUTE-009 · Offline C example

For use after the specification-only exercise. This project example
uses the signed supplier's exercise.zip. Keep the original answer.
No peer service, wallet, secrets or traffic generation are required.

Use Python 3.10+, Bash, cc with C99 support, pkg-config and OpenSSL
libcrypto with Ed25519 support. Start in the unpacked example directory
with the original exercise.zip. Validate the archive SHA-256 against
`1ef60992d421c0c9424ed1afde117a781e31d94e78a9342d9ed5adb600b6a1c3`.
Use a fresh private directory and run only trusted source.

```sh
out=$(mktemp -d)
python3 -ISB -m zipfile -e exercise.zip "$out/task"
bash experiments/route-009/evidence_run.sh "$out"
cmp "$out/c.bin" "$out/retry.bin"
```

Return c.bin and retry.bin to the reviewer with the build description,
host.json and pairs.jsonl. The first file records only original events.
The second includes two failing copies per frame, then records only
the original decisions. Each failure checks the entire observer and
output buffer. See test_evidence.c for separate timing and capacity
checks on copies. The host adapters read a trusted stream built by
evidence_fixture.py. Never feed an untrusted prepared stream to the C
adapter. Only the fixture compiler validates the exercise identifier.

For optional CPU replay install Unicorn 2.1.4, pyelftools 0.32,
ziglang 0.14.1 and cryptography 50.0.2 into an isolated environment
before going offline. Use a clang with ARMv7-M, RV32 and AArch64
backends. These are local services on the host computer.

```sh
python3 -IB experiments/route-009/evidence_cpu.py "$out/task" "$out/cpu"
for file in "$out"/cpu/*.bin; do cmp "$file" "$out/c.bin" || exit 1; done
```

The device constructs the signed inputs. Verification and hashing run
on the host, using OpenSSL for native C and Python cryptography and
hashlib in the emulator. Observer tables last one history. The device
forgets both ports on every boot. This is a fixed synthetic registry
and a bounded offline exercise under a single operator. Implementation
and redistribution terms remain open.
