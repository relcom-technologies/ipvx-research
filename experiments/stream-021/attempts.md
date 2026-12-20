# STREAM-021 · Changes to the procedure

## 2026-12-20 · Missing image before first startup

The first command at `bb868c0ada77ffba111881a2bdc99d64a2f1df4d` stopped
before Docker could start the container for the short control from
node 1. The local STREAM-020 image was no longer present and pulling
was disabled. Docker returned 125. There were no workers or frames.
The [32-byte output](attempts/no-image.xz) is an empty XZ stream with
SHA-256 `0040f94d11d0039505328a90b2ff48968db873e9e7967307631bf40ef5679275`.

The five inputs were compared with the source checkout. A rebuild
produced local image
`sha256:cd10a5cd54bb3ac62efeef508a9f3fb5e94da8652af7de501ac6672fff30e316`.
A network-disabled version probe confirmed Python 3.12.16 and
cryptography 50.0.2. Inspect the local image ID and architecture
before opening each output stream. Begin again at the same first
case using a fresh directory, preserving the original order, checks,
deadlines, worker binary and resource limits.

The Python sender uses the same 12-second initial readiness wait as
the receiver. With the default five seconds a short source could
stop during the scheduled 5.8-second interval between IXO3 selection
and round 3. This startup setting was in place before the first
command. The group, recovery and grant deadlines are unchanged.
