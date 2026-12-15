#!/usr/bin/env bash
# Runs every model and stores the raw ProVerif output in results/.
# Uses `proverif` from PATH; set PROVERIF=/path/to/proverif to use another binary.
set -u
cd "$(dirname "$0")"
PV="${PROVERIF:-proverif}"
mkdir -p results
for f in handover handover_leaked_ska handover_no_sid handover_no_nonce; do
  start=$(date +%s)
  "$PV" "$f.pv" > "results/$f.txt" 2>&1
  echo "== $f.pv ($(( $(date +%s) - start )) s wall clock)"
  grep -E '^RESULT' "results/$f.txt"
done
