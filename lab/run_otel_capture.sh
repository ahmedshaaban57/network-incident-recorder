#!/usr/bin/env sh
# OpenTelemetry lab: a Go client instrumented with the upstream otelhttp transport and
# otelhttptrace (go.opentelemetry.io/contrib v0.73.0, otel SDK v1.48.0) calls a Go server behind
# otelhttp's handler; both export spans over OTLP/HTTP to a small receiver that writes OTLP JSON
# with the Collector's pdata encoder. tcpdump records the wire as ground truth. Isolated like
# run_capture.sh (private network + mount namespace, loopback only). Needs root, tcpdump, and
# the binaries from `sh tools/otel-lab/build.sh` (Go 1.26, fetched through the Go module proxy).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out/otel}"
BIN="${OTEL_LAB_BIN:-$HERE/../tools/otel-lab/bin}"
mkdir -p "$OUT"
rm -f "$OUT"/*
exec unshare -mn sh "$HERE/otel_inner.sh" "$HERE" "$OUT" "$BIN"
