#!/usr/bin/env sh
# Replace transcribed fixtures with the live OSV records (requires network).
set -eu
cd "$(dirname "$0")/../fixtures/advisories"
for id in GHSA-jfh8-c2jp-5v3q GHSA-j8r2-6x86-q33q GHSA-v845-jxx5-vc9f GHSA-35jh-r3h4-6jhm GO-2023-2102 GHSA-h5c8-rqwp-cp95; do
  curl -fsSL "https://api.osv.dev/v1/vulns/$id" -o "live-$id.json" && echo "fetched $id"
done
echo "Live records saved as live-*.json; compare them with the transcribed fixtures before replacing."
