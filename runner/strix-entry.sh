#!/bin/sh
# Strix runs its tools in a Docker sandbox, so the Strix runner starts its own Docker daemon inside the Fly Machine VM.
set -e
dockerd >/var/log/dockerd.log 2>&1 &
for i in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
exec python -m prism_scanner.runner
