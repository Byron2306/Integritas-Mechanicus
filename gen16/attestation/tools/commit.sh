#!/usr/bin/env bash
# Commit helper for gen16 work: refuses to commit on main, runs tests and the secret scan first.
# Usage: gen16/attestation/tools/commit.sh "message"
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
branch=$(git rev-parse --abbrev-ref HEAD)
[ "$branch" = "foedus-gen16-attestation" ] || { echo "refusing: on $branch"; exit 2; }
git add gen16/
python3 -m unittest discover -s gen16/attestation/tests 2>&1 | tail -3
python3 gen16/attestation/tools/secret_scan.py
git commit -q -m "$1"
git log --oneline -1
