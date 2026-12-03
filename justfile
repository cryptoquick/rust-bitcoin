alias ulf := update-lock-files

_default:
  @just --list

build:
  nix build

check:
  nix flake check

develop:
  nix develop

fmt:
  nix fmt

update:
  nix flake update

test:
  nix develop --command cargo test --workspace

lint:
  nix develop --command cargo clippy --workspace --exclude bitcoin-fuzz --all-targets

update-lock-files:
  nix develop --command cargo rbmt lock

check-error-reexports:
  {{justfile_directory()}}/contrib/check-error-reexports.sh

[group('scripts')]
@query-api crate command:
  {{justfile_directory()}}/contrib/api.sh $1 $2

[group('scripts')]
gen-dep-tree:
  {{justfile_directory()}}/contrib/gen-dep-tree.sh
