#!/usr/bin/env bash
# Exercise the actual C interface and require the named tests to run.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CGO_ENABLED=1
unset GHOST_REAL_PROOF_REQUEST GHOST_ROOT_FIXTURE_REQUEST GHOST_WRITE_ROOT_FIXTURES
unset GHOST_ROOT_FIXTURE_DIR GHOST_ORDINARY_FIXTURE_DIR GHOST_ALTERNATIVE_RELEASE
unset GHOST_REGISTERED_REQUEST GHOST_REGISTERED_PROOF GHOST_RELEASE_BUNDLE
unset GHOST_ROOT_PROOF_DIR GHOST_GUARD_CASES
cargo_args=(--release --locked --manifest-path ghostverifier/Cargo.toml)
target=${CARGO_TARGET_DIR:-"$PWD/build/cache/ghostverifier"}
case "$target" in
    /*) ;;
    *) target="$PWD/$target" ;;
esac

# Use the default-feature archive, even when a local build exists elsewhere.
link_verifier() {
    cargo build "${cargo_args[@]}" --target-dir "$target"
    export CGO_LDFLAGS="-L$target/release ${CGO_LDFLAGS:-}"
    export LIBRARY_PATH="$target/release${LIBRARY_PATH:+:$LIBRARY_PATH}"
}

go_cases() {
    local tags=$1 package=$2 pattern name
    shift 2
    pattern=$(IFS='|'; echo "$*")
    go test -mod=readonly -count=1 -tags "$tags" -v -run "^($pattern)$" "$package" | tee "$work/go.log"
    for name in "$@"; do
        grep -Fq -- "--- PASS: $name (" "$work/go.log" || {
            echo "Missing passing test $name" >&2
            exit 1
        }
    done
}

rust_cases() {
    local suite=$1 count=$2
    shift 2
    cargo test "${cargo_args[@]}" --target-dir "$target" --test "$suite" "$@" -- --test-threads=1 |
        tee "$work/rust.log"
    grep -Fq "test result: ok. $count passed; 0 failed; 0 ignored;" "$work/rust.log" || {
        echo "Expected $count passing tests in $suite" >&2
        exit 1
    }
}

registered_input() {
    GHOST_REGISTERED_REQUEST="$work/registered.bin" go_cases ghostrelease ./core/ghostpriv TestRegisteredPublicRootInputs
    cargo run "${cargo_args[@]}" --target-dir "$target" --example registeredroot -- "$work/registered.bin" --check
}

case "${1:-}" in
    bundle)
        # Derive the request in Go. Keep the parallel prover separate from
        # the release verifier, which always uses default features.
        link_verifier
        GHOST_ROOT_FIXTURE_REQUEST="$work/request.bin" go_cases ghostrelease ./core/ghostpriv TestRootFixtureInputs
        cargo run "${cargo_args[@]}" --features ghost-proofs/parallel --target-dir "$target/prover" \
            --example rootfixture -- --release-bundle "$work/request.bin" "$work"
        GHOST_RELEASE_BUNDLE="$work/bundle_root.bin" go_cases ghostrelease ./core/ghostpriv TestProductionBundleBlock
        ;;
    registered)
        # Opt in to the large production prover. Link the release verifier
        # separately with its usual default features and pinned key.
        link_verifier
        registered_input
        cargo run "${cargo_args[@]}" --features ghost-proofs/parallel --target-dir "$target/prover" \
            --example registeredroot -- "$work/registered.bin" "$work/proof"
        GHOST_REGISTERED_PROOF="$work/proof/shrink.bin" go_cases ghostrelease ./core/ghostpriv TestRegisteredPublicRootBlock
        ;;
    roots)
        link_verifier
        GHOST_ROOT_FIXTURE_REQUEST="$work/request.bin" go_cases ghostproofs ./core/ghostpriv TestRootFixtureInputs
        GHOST_WRITE_ROOT_FIXTURES="$work" rust_cases root_verify 2
        GHOST_ROOT_FIXTURE_DIR="$work" go_cases ghostproofs ./core/ghostpriv \
            TestFullTimingInputs TestLinkedRootVerifierTiming \
            TestLinkedRootKeys TestLinkedRootBundle TestLinkedRootPublic TestLinkedRootBundleBlock
        ;;
    statements)
        link_verifier
        registered_input
        go_cases ghostrelease ./core/ghostpriv TestRegisteredPublicRootBlock TestProductionBundleBlock
        GHOST_ROOT_FIXTURE_REQUEST="$work/request.bin" go_cases ghostrelease ./core/ghostpriv TestRootFixtureInputs
        cargo run "${cargo_args[@]}" --target-dir "$target" --example ordinaryfixture -- "$work"
        export GHOST_ORDINARY_FIXTURE_DIR="$work"
        go_cases ghostrelease ./core/ghostpriv TestRealProofOrdinaryAlternatives TestProductionRootVerifier TestRealProofOrdinaryV2 \
            TestGhostDataStatementCarriesFingerprint TestGhostDataVerifierPlainRejection \
            TestGhostHoldContextLayout TestGhostVerifierKnownAnswerPreimage TestRealProofPolicyReveal
        go_cases ghostproofs ./core/txpool/ghostpool TestRealProofDataLifecycle
        rust_cases data_reveal 12
        rust_cases hold 3
        rust_cases know_action 4
        rust_cases know_preimage 7
        rust_cases policy_reveal 5
        ;;
    returns)
        link_verifier
        export GHOST_GUARD_CASES="$work"
        go_cases ghostrelease ./core/ghostpriv TestGuardReturnInputs
        for item in original reserved; do
            cargo run "${cargo_args[@]}" --target-dir "$target" --example actionfixture -- \
                "$work/$item.req" "$work/$item.bin"
            gzip -n -9 -c "$work/$item.bin" > "$work/$item.bin.gz"
        done
        python3 build/return-budget.py
        ;;
    holding)
        # Keep the test prover out of every archive the node links.
        link_verifier
        target="$target/holding-tests"
        rust_cases hold 4 --features unsettled-points-test
        grep -Fq 'test real::real_proof ... ok' "$work/rust.log"
        # Regenerate the known answer and a competing release for the same B.
        gzip -cd core/txpool/ghostpool/testdata/real_data_lifecycle.bin.gz > "$work/saved"
        head -c 74 "$work/saved" > "$work/request.bin"
        cargo run "${cargo_args[@]}" --target-dir "$target" --features unsettled-points-test \
            --example datalifecyclefixture -- "$work/request.bin" "$work/lifecycle" "$work/release"
        cmp "$work/saved" "$work/lifecycle"
        GHOST_ALTERNATIVE_RELEASE="$work/release" go_cases ghostproofs ./core/txpool/ghostpool TestRealProofDataAlternatives TestRealProofDataInclusion
        ;;
    *)
        echo "usage: $0 roots|statements|holding|registered|bundle|returns" >&2
        exit 2
        ;;
esac
