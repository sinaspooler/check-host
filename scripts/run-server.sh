#!/usr/bin/env sh
# check-host server launcher (Linux/macOS). See README for flags.
set -e
cd "$(dirname "$0")/.."

if [ ! -f check-host-server-linux-amd64 ] && [ ! -x "$(command -v go)" ]; then
  echo "No server binary and no Go toolchain found."
  echo "Download check-host-server-linux-amd64 from GitHub Releases next to this script."
  exit 1
fi

BIN=./check-host-server-linux-amd64
if [ ! -f "$BIN" ]; then
  echo "Building server from source..."
  go build -o "$BIN" ./cmd/server
fi

exec "$BIN" -addr "${ADDR:-:8437}" -web ./web -db "${DB:-check-host.db}"
