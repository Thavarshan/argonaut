#!/usr/bin/env bash
# Check that every text file in the repository has lines of at most 80
# characters. Cargo.lock, LICENSE-* files, tests/fixtures, Markdown
# reference links and GitHub Action SHA pins are exempt.
set -euo pipefail

status=0

while IFS= read -r -d '' file; do
  # Print each long line as file:line and mark the run as failed.
  if ! awk '
    /^[ ]*\[[^]]+\]: https?:/ { next }
    /^[[:space:]]*uses:/ &&
      /@[[:xdigit:]]{40}"?[[:space:]]*$/ { next }
    length($0) > 80 {
      printf "%s:%d: line has %d characters\n", FILENAME, FNR, length($0)
      failed = 1
    }
    END { exit failed }
  ' "$file"; then
    status=1
  fi
done < <(
  find . -type f \
    ! -path './.git/*' \
    ! -path './target/*' \
    ! -path '*/__pycache__/*' \
    ! -path './tests/fixtures/*' \
    ! -name 'Cargo.lock' \
    ! -name 'LICENSE-*' \
    -print0
)

exit "$status"
