#!/bin/sh
# Checks that the subjects of a range of commits follow Conventional Commits: tools/commits.sh origin/main..HEAD
types='feat|fix|perf|refactor|style|test|docs|build|ci|chore|revert'
bad=$(git log --no-merges --format='%h %s' "${1:-HEAD}" | grep -vE "^[0-9a-f]+ ($types)(\([a-z0-9-]+\))?!?: [a-z].{0,70}[^.]\$") || exit 0
printf 'Not a conventional subject:\n%s\n' "$bad" >&2
exit 1
