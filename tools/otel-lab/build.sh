#!/usr/bin/env sh
# Build the OpenTelemetry lab binaries (client, server, receiver) into tools/otel-lab/bin.
# Versions are pinned in go.mod/go.sum. Needs Go 1.24+ with GOTOOLCHAIN=auto (fetches go1.26.0).
set -e
cd "$(dirname "$0")"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.0+auto}" CGO_ENABLED=0
go build -trimpath -o bin/ ./client ./server ./receiver
go version
