alias ulf := update-lock-files
alias ci-api := ci-generate-api
alias check-local := check

export RBMT_LOG_LEVEL := env("RBMT_LOG_LEVEL", "progress")

_default:
  @just --list

build:
  nix build

check:
  nix flake check

develop:
  nix develop

fmt:
  cargo rbmt fmt

update:
  nix flake update

test:
  nix develop --command cargo test --workspace

lint:
  nix develop --command cargo clippy --workspace --exclude bitcoin-fuzz --all-targets

update-lock-files:
  nix develop --command cargo rbmt lock

ci:
  nix develop .#ci

# cargo-rbmt baselines with `git switch --detach`; that aborts on a dirty tree.
ci-generate-api:
  nix develop .#ci --command bash "{{justfile_directory()}}/contrib/generate-api-worktree.sh"

ci-bench:
  nix develop .#ci --command bash -c 'cd benches && cargo generate-lockfile && cargo rbmt run --toolchain stable --lockfile existing -- bench -- --test'

ci-prerelease:
  nix develop .#ci --command bash "{{justfile_directory()}}/contrib/prerelease-allow-dirty.sh"

ci-embedded:
  nix develop .#ci --command bash -c 'set -euo pipefail; (cd bitcoin/embedded && cargo generate-lockfile && source ./scripts/env.sh && cargo rbmt run --toolchain nightly --lockfile existing -- run --target thumbv7m-none-eabi); (cd hashes/embedded && cargo generate-lockfile && source ./scripts/env.sh && cargo rbmt run --toolchain nightly --lockfile existing -- run --target thumbv7m-none-eabi); (cd hashes/embedded && source ./scripts/env.sh && cargo rbmt run --toolchain nightly --lockfile existing -- run --target thumbv7m-none-eabi --features=alloc); (cd hashes/embedded && source ./scripts/env.sh && cargo rbmt run --toolchain nightly --lockfile existing -- run --target thumbv7m-none-eabi --features=alloc,hex)'

ci-cross-aarch64:
  nix develop .#ci --command bash -c 'export CARGO_TARGET_DIR="{{justfile_directory()}}/target/ci-aarch64"; cp Cargo-recent.lock Cargo.lock && cargo test --target aarch64-unknown-linux-gnu'

ci-cross-s390x:
  nix develop .#ci --command bash -c 'export CARGO_TARGET_DIR="{{justfile_directory()}}/target/ci-s390x"; cp Cargo-recent.lock Cargo.lock && cargo test --target s390x-unknown-linux-gnu'

ci-cross: ci-cross-aarch64 ci-cross-s390x
  @true

ci-i686:
  nix develop .#ci --command bash -c 'export CARGO_TARGET_DIR="{{justfile_directory()}}/target/ci-i686"; if [ -n "${P2MR_I686_GLIBC_DEV:-}" ]; then export CPATH="${P2MR_I686_GLIBC_DEV}/include${CPATH:+:$CPATH}"; fi; cargo test --target i686-unknown-linux-gnu'

ci-asan:
  nix develop .#ci --command bash -c 'if [ -z "${P2MR_NIGHTLY_TOOLCHAIN:-}" ]; then echo "P2MR_NIGHTLY_TOOLCHAIN is unset"; exit 1; fi; export PATH="$P2MR_NIGHTLY_TOOLCHAIN/bin:$PATH"; cp Cargo-recent.lock Cargo.lock; cd hashes && ./contrib/sanitizer.sh'

ci-kani:
  nix develop .#ci --command bash -c 'if ! command -v kani >/dev/null 2>&1; then echo "kani is not on PATH (nixpkgs has no kani attribute)"; exit 1; fi; kani --version >/dev/null; cp Cargo-recent.lock Cargo.lock; cargo kani --only-codegen'

ci-policy:
  nix develop .#ci --command ./contrib/check-for-policy-violations.sh

ci-reexports:
  nix develop .#ci --command bash -c 'if [ -n "${P2MR_HOST_LIBS:-}" ]; then export LD_LIBRARY_PATH="${P2MR_HOST_LIBS}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; fi; contrib/generate-primitives-re-export-test.sh && (cd ./primitives && cargo test --all-features) && contrib/generate-bitcoin-re-export-test.sh && (cd ./bitcoin && cargo test --all-features) && contrib/check-error-reexports.sh'

ci-encodable:
  nix develop .#ci --command ./contrib/check-encodable-coverage.sh

ci-mutants:
  nix develop .#ci --command bash -c 'git diff origin/p2mr.. -- "*.rs" | tee git.diff && cargo mutants --no-shuffle --in-diff git.diff'

# Check error re-exports.

check-error-reexports:
  {{justfile_directory()}}/contrib/check-error-reexports.sh

[group('scripts')]
@query-api crate command:
  {{justfile_directory()}}/contrib/api.sh $1 $2

# Generate a dependency tree for workspace crates.

[group('scripts')]
gen-dep-tree:
  {{justfile_directory()}}/contrib/gen-dep-tree.sh
