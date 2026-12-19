#!/usr/bin/env bash
# Run from the repository root with a local compiler image and fresh target.
set -euo pipefail
set -C
[[ $# == 2 && "$1" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 2
[[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$1")" == linux/arm64 ]] || exit 2
out=$2
umask 077
mkdir "$out"
bash experiments/interop-007/build.sh "$1" "$out"
mkdir "$out/src"
cp experiments/interop-008/ports/peer.go experiments/stream-002/{wire,object,switch,grant}.go "$out/src/"
(
  cd "$out/src"
  export GOTOOLCHAIN=local GOWORK=off GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64
  go build -buildvcs=false -trimpath -o ../peer peer.go wire.go object.go switch.go grant.go
)
