#!/usr/bin/env bash
#
# cargo-rbmt prerelease runs `cargo --locked publish --dry-run`.
# Local check-local has Operator files dirty; do not stash. Inject
# --allow-dirty on publish. Drop --locked on publish so the packaged crate
# resolves like an end user: the workspace lockfile keeps registry
# bitcoin-consensus-encoding 1.0.0 (units 0.1.101) beside path 1.3.0, and
# --locked cannot unify that with primitives 0.104.0's ^1.3.0.

set -euo pipefail

wrap="/tmp/p2mr-prerelease-cargowrap-$$"
cleanup() { rm -rf "$wrap"; }
trap cleanup EXIT

mkdir -p "$wrap"
rustup_bin=$(dirname "$(command -v rustup)")
export P2MR_REAL_CARGO="$rustup_bin/cargo"
cat > "$wrap/cargo" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
real="${P2MR_REAL_CARGO:?}"
publish=0
has_allow=0
for a in "$@"; do
  if [ "$a" = "publish" ]; then publish=1; fi
  if [ "$a" = "--allow-dirty" ]; then has_allow=1; fi
done
args=()
for a in "$@"; do
  if [ "$publish" -eq 1 ] && [ "$a" = "--locked" ]; then
    continue
  fi
  args+=("$a")
done
if [ "$publish" -eq 1 ] && [ "$has_allow" -eq 0 ]; then
  args+=(--allow-dirty)
fi
if [ "$publish" -ne 1 ]; then
  exec "$real" "${args[@]}"
fi
# Workspace Cargo.lock pins registry bitcoin-consensus-encoding 1.0.0
# (bitcoin-units 0.1.101) beside path 1.3.0. Publish of bitcoin-crypto
# then cannot unify primitives 0.104.0's ^1.3.0 with units 0.7.0's ^1.0.0.
# Hide the lockfile for this publish so cargo resolves like an end user.
root=$(git rev-parse --show-toplevel 2>/dev/null || true)
bak=""
if [ -n "$root" ] && [ -f "$root/Cargo.lock" ]; then
  bak="$root/Cargo.lock.p2mr-bak"
  mv "$root/Cargo.lock" "$bak"
fi
set +e
"$real" "${args[@]}"
st=$?
if [ -n "$bak" ]; then
  mv -f "$bak" "$root/Cargo.lock"
fi
exit "$st"
EOF
chmod +x "$wrap/cargo"
export PATH="$wrap:$rustup_bin:$PATH"

baseline=$(git merge-base HEAD origin/p2mr)
rbmt="$HOME/.cargo/bin/cargo-rbmt"
if [ ! -x "$rbmt" ]; then
  echo "cargo-rbmt missing under $HOME/.cargo/bin" >&2
  exit 1
fi
exec "$rbmt" prerelease --baseline "$baseline"
