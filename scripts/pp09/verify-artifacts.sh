#!/usr/bin/env bash
# Verify committed PP09 raw-artifact hashes and that docs/pp09/tables.md is the
# exact output of scripts/pp09/summarize.py over the committed raw data.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
(cd docs/pp09/raw && sha256sum -c SHA256SUMS)
python3 scripts/pp09/summarize.py docs/pp09/raw | diff -u docs/pp09/tables.md - && echo "tables.md matches summarize.py output"
