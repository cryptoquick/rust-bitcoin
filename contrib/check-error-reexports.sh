#!/usr/bin/env bash
#
# Check that every error type defined in an `error` submodule is re-exported
# at the parent module level.
#
# The policy is: if a type is defined at `foo::error::BarError` then it must
# also be accessible as `foo::BarError` (i.e. re-exported by the parent module).
#
# Generates the workspace API text files with `cargo rbmt api`
# and uses them to
# verify the policy. Types are identified by
# `pub struct` or `pub enum` lines whose path contains `::error::` as a path
# segment (not as part of a type name). A re-export is present when the same
# type name appears at the parent path in any `pub struct`, `pub enum`, or
# `pub type` line (without the `::error::` segment).
#
# cargo-rbmt opens rustdoc JSON named from the package (hyphens to
# underscores): target/doc/bitcoin_p2mr_units.json,
# target/doc/bitcoin_p2mr_primitives.json, target/doc/bitcoin_p2mr_pqc.json.
# Lib names stay bitcoin_units / bitcoin_primitives / bitcoin, so rustdoc
# writes those JSON files. After rustdoc, copy them to the names rbmt
# expected. Missing those files is "Error running API check: No such file
# or directory (os error 2)".
#
# Usage: ./contrib/check-error-reexports.sh

set -euo pipefail

main() {
    check_required_commands

    generate_api_files

    local has_violations=false

    # Auto-discover all crates that have API files.
    while IFS= read -r api_file; do
        local crate
        crate=$(basename "$(dirname "$(dirname "$api_file")")")

        # Collect all types defined in ::error:: submodules.
        # We match `pub struct` and `pub enum` lines where the path contains
        # `::error::` as a segment, and the type name is the final segment
        # (no further `::` after the type name).
        local error_module_types
        error_module_types=$(grep -oP '^(?:#\[non_exhaustive\] )?pub (?:struct|enum|use) \K[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*::error::[A-Za-z0-9_]+Error(?=\(|;|\s|<|$)' "$api_file" \
            | sort -u || true)

        if [[ -z "$error_module_types" ]]; then
            say "$crate: OK (no ::error:: submodule types found)"
            continue
        fi

        local violations=""

        while IFS= read -r type_path; do
            # Derive the expected re-export path by removing the `::error` segment.
            # e.g. foo::bar::error::BazError -> foo::bar::BazError
            local parent_path
            parent_path="${type_path/::error::/::}"

            # Escape the path for use as a fixed string in grep.
            local escaped
            escaped=$(printf '%s' "$parent_path" | sed 's/[.[\*^$]/\\&/g')

            # A re-export is present when pub struct, enum, or type appears at
            # exactly this path (followed by end-of-input, whitespace, or `(`).
            # The line may be prefixed with an attribute such as `#[non_exhaustive]`.
            if ! grep -qP "^(?:#\[[^\]]+\] )?pub (?:struct|enum|type|use) ${escaped}(?:\(|;|\s|<|$)" "$api_file"; then
                violations="${violations}  - ${type_path} -> missing ${parent_path}"$'\n'
            fi
        done <<< "$error_module_types"

        if [[ -n "$violations" ]]; then
            has_violations=true
            say_err "Crate '$crate': error types without a parent-level re-export:"
            say_err "$violations"
        else
            say "$crate: OK"
        fi
    done < <(find . -path "*/api/all-features.txt" | sort)

    if $has_violations; then
        err "Some error types are missing a re-export in the parent module."
    fi

    say "All checks passed."
}

check_required_commands() {
    need_cmd cargo
    need_cmd find
    need_cmd grep
    need_cmd mktemp
    need_cmd sed
    need_cmd sort
}

# rustdoc writes lib-name JSON; cargo-rbmt 0.5.5 opens package-name JSON.
install_p2mr_cargo_wrap() {
    local wrap="$1"
    mkdir -p "$wrap"
    export P2MR_REAL_CARGO
    P2MR_REAL_CARGO=$(command -v cargo)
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
    chmod +x "$wrap/cargo"
}

generate_api_files() {
    local wrap
    wrap=$(mktemp -d)
    install_p2mr_cargo_wrap "$wrap"

    say "Generating API files with cargo rbmt api..."
    set +e
    PATH="$wrap:$PATH" cargo rbmt api --snapshot > /dev/null
    local c=$?
    set -e
    rm -rf "$wrap"
    if [ "$c" -ne 0 ]; then
        exit "$c"
    fi
}

say() {
    echo "$1"
}

say_err() {
    echo "$1" >&2
}

err() {
    echo "$1" >&2
    exit 1
}

need_cmd() {
    if ! command -v "$1" > /dev/null 2>&1; then
        err "need '$1' (command not found)"
    fi
}

#
# Main script
#
main "$@"
exit 0
