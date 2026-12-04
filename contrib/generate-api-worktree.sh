#!/usr/bin/env bash
#
# Run `cargo rbmt api --baseline` in a clean HEAD worktree.
# cargo-rbmt uses `git switch --detach`, which aborts on a dirty tree.
# Cargo.lock is gitignored, so after each switch copy that tree's
# Cargo-recent.lock or cargo re-resolves and rejects yanked baseline pins.

set -euo pipefail

repo=$(git rev-parse --show-toplevel)
baseline=$(git merge-base HEAD "origin/${GITHUB_BASE_REF:-p2mr}")
wt="/tmp/p2mr-rbmt-api-$$"
wrap="/tmp/p2mr-rbmt-gitwrap-$$"

cleanup() {
  cd "$repo" || true
  git worktree remove --force "$wt" >/dev/null 2>&1 || true
  rm -rf "$wt" "$wrap"
  git worktree prune >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p "$wrap"
export P2MR_REAL_GIT
P2MR_REAL_GIT=$(command -v git)
cat > "$wrap/git" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
real="${P2MR_REAL_GIT:?}"
"$real" "$@"
status=$?
if [ "$status" -eq 0 ] && [ "${1:-}" = "switch" ]; then
  root=$("$real" rev-parse --show-toplevel 2>/dev/null || true)
  if [ -n "$root" ] && [ -f "$root/Cargo-recent.lock" ]; then
    cp "$root/Cargo-recent.lock" "$root/Cargo.lock"
  fi
fi
exit $status
EOF
chmod +x "$wrap/git"
export PATH="$wrap:$PATH"

git worktree add --detach "$wt" HEAD
cd "$wt"
if [ -f Cargo-recent.lock ]; then
  cp Cargo-recent.lock Cargo.lock
fi
set +e
cargo rbmt api --baseline "$baseline"
c=$?
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  exit "$c"
fi
test "$c" -eq 0 || test "$c" -eq 2
