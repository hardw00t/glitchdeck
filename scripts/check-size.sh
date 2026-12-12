#!/bin/sh
set -eu

cd "$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
export LC_ALL=C

module=$(go list -m)
complexity=$(gocyclo -ignore '(^|/)scripts/|_test\.go$' .)
length=$(go run scripts/funcsize.go "$module")
offenders=$(
    {
        printf '%s\n' "$complexity" | awk -v module="$module" '$1 > 30 {
            dir = $4
            sub(/[^/]+$/, "", dir)
            sub(/\/$/, "", dir)
            print module (dir == "" ? "" : "/" dir), $3
        }'
        printf '%s\n' "$length"
    } | sort -u
)

if [ "${1:-}" = --list ]; then
    printf '%s\n' "$offenders" | awk 'NF'
    exit 0
fi

new=$(printf '%s\n' "$offenders" | awk '
    FILENAME == ARGV[1] { baseline[$0] = 1; next }
    NF && !($0 in baseline)
' scripts/size-baseline.txt -)
if [ -n "$new" ]; then
    printf 'Functions exceeding complexity 30 or body length 100:\n%s\n' "$new" >&2
    exit 1
fi
