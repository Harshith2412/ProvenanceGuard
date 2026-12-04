#!/usr/bin/env sh
# Generate REAL SBOMs from public images with Syft (requires syft + network). Not run in the build sandbox.
set -eu
OUT="$(dirname "$0")/../fixtures/sboms/syft"
mkdir -p "$OUT"
for img in python:3.12-slim node:20-alpine nginx:1.25 eclipse-temurin:17-jre golang:1.21-alpine; do
  digest=$(docker buildx imagetools inspect "$img" --format '{{json .Manifest.Digest}}' | tr -d '"')
  name=$(echo "$img" | tr ':/' '__')
  syft "$img@$digest" -o spdx-json="$OUT/$name.spdx.json" -o cyclonedx-json="$OUT/$name.cdx.json"
  echo "$img@$digest" > "$OUT/$name.digest"
done
