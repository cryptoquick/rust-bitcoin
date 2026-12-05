#!/usr/bin/env bash
#
# Run `cargo rbmt api --baseline` in a clean HEAD worktree.
# cargo-rbmt uses `git switch --detach`, which aborts on a dirty tree.
# Cargo.lock is gitignored, so after each switch copy that tree's
# Cargo-recent.lock or cargo re-resolves and rejects yanked baseline pins.
#
# cargo-rbmt opens rustdoc JSON named from the package (hyphens to
# underscores): target/doc/bitcoin_p2mr_units.json,
# target/doc/bitcoin_p2mr_primitives.json, target/doc/bitcoin_p2mr_pqc.json.
# Lib names stay bitcoin_units / bitcoin_primitives / bitcoin, so rustdoc
# writes those JSON files. After rustdoc, copy them to the names rbmt
# expected. Missing those files is "Error running API check: No such file
# or directory (os error 2)".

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
export P2MR_REAL_CARGO
P2MR_REAL_GIT=$(command -v git)
P2MR_REAL_CARGO=$(command -v cargo)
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
cat > "$wrap/cargo" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
real="${P2MR_REAL_CARGO:?}"
"$real" "$@"
status=$?
is_rustdoc=0
for arg in "$@"; do
  if [ "$arg" = "rustdoc" ]; then
    is_rustdoc=1
    break
  fi
done
if [ "$status" -eq 0 ] && [ "$is_rustdoc" -eq 1 ]; then
  roots=()
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    roots+=("$CARGO_TARGET_DIR")
  fi
  if [ -d "$(pwd)/target" ]; then
    roots+=("$(pwd)/target")
  fi
  if [ -d "$(pwd)/../target" ]; then
    roots+=("$(pwd)/../target")
  fi
  for root in "${roots[@]}"; do
    doc="$root/doc"
    [ -d "$doc" ] || continue
    if [ -f "$doc/bitcoin_units.json" ]; then
      cp -f "$doc/bitcoin_units.json" "$doc/bitcoin_p2mr_units.json"
    fi
    if [ -f "$doc/bitcoin_primitives.json" ]; then
      cp -f "$doc/bitcoin_primitives.json" "$doc/bitcoin_p2mr_primitives.json"
    fi
    if [ -f "$doc/bitcoin.json" ]; then
      cp -f "$doc/bitcoin.json" "$doc/bitcoin_p2mr_pqc.json"
    fi
  done
fi
exit $status
EOF
chmod +x "$wrap/git" "$wrap/cargo"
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
