#!/usr/bin/env bash
# Times `secretrail scan` over this machine's real agent transcripts.
# Prints only aggregate numbers (never findings).
set -euo pipefail
bin=${1:-./secretrail}
runs=${RUNS:-5}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
times=()
for i in $(seq "$runs"); do
  "$bin" scan --quiet --fail-on none --json --output "$out/r.json" "${@:2}"
  times+=("$(jq -r .summary.duration_seconds "$out/r.json")")
done
jq -r '.summary | "files=\(.files_scanned) bytes=\(.bytes_scanned) records=\(.records_scanned)"' "$out/r.json"
printf '%s\n' "${times[@]}" | sort -n | awk '{a[NR]=$1} END {printf "runs=%d min=%.2fs median=%.2fs max=%.2fs\n", NR, a[1], a[int((NR+1)/2)], a[NR]}'
