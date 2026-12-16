#!/usr/bin/env bash
# Build the ARTEX binary outside the codespace and leave it where the
# devcontainer picks it up. Run this on any machine with Go >= 1.24; it must not
# be run inside the codespace, where the toolchain would cost 3.4 GB of the
# storage allowance.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/artex-linux-amd64 ./cmd/artex
ls -la dist/artex-linux-amd64
sha256sum dist/artex-linux-amd64
