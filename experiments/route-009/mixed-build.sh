#!/usr/bin/env bash
# Build the disposable lab from an allowlist, without mounting the checkout.
set -euo pipefail
umask 077
[[ $# == 1 && -d "$1" && ! -L "$1" ]] || exit 2
out=$(cd "$1" && pwd -P)
mkdir "$out/build"
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/{ipvx.c,ipvx.h,capture.c} bcp/requirements.lock |
  tar xf - -C "$out/build"
cp experiments/stack-002/ethernet.Dockerfile "$out/build/Dockerfile"
printf '\nCOPY nine /opt/lab/bin/nine\n' >> "$out/build/Dockerfile"
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local GOOS=linux GOARCH=arm64 CGO_ENABLED=0
  go test -tags stacklab -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -c -o "$out/build/nine" .
)
shasum -a 256 "$out/build/nine" | cut -d" " -f1 > "$out/executable.sha256"
docker build --platform linux/arm64 --quiet "$out/build" > "$out/image.txt"
cat "$out/image.txt" "$out/executable.sha256"
