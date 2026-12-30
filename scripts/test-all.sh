#!/usr/bin/env bash
# Run all automated suites and build the device targets without flashing hardware.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

command -v bitcoind >/dev/null || { echo 'Full tests require bitcoind in PATH' >&2; exit 1; }

echo '== Rust workspace, CLI, WASM API and Pico simulator =='
cargo test --workspace --locked

echo '== Bitcoin Core regtest (isolated local node) =='
cargo test --locked --test regtest_consensus -- --include-ignored

echo '== RP2040 release firmware (all binaries) =='
(cd pico && cargo build --locked --release --bins)

echo '== Production WASM, web build and Chromium/Pico end-to-end tests =='
(
    cd web
    pnpm install --frozen-lockfile
    pnpm run test:e2e
)

echo '== Android unit tests (Debug and Release) and Debug APK =='
(
    cd pico-android-helper
    ./gradlew :app:testDebugUnitTest --rerun :app:testReleaseUnitTest --rerun :app:assembleDebug
)

echo '== Instrumented host Rust line coverage =='
# Prefer rustup's llvm-tools-preview. Explicit tool paths take precedence.
if [[ -z ${LLVM_PROFDATA:-} && -z ${LLVM_COV:-} ]]; then
    tools="$(rustc --print target-libdir)/../bin"
    major="$(rustc -vV | awk -F '[ .]' '/^LLVM version:/ {print $3}')"
    if [[ -x "$tools/llvm-profdata" && -x "$tools/llvm-cov" ]]; then
        export LLVM_PROFDATA="$tools/llvm-profdata" LLVM_COV="$tools/llvm-cov"
    elif command -v "llvm-profdata-$major" >/dev/null && command -v "llvm-cov-$major" >/dev/null; then
        export LLVM_PROFDATA="llvm-profdata-$major" LLVM_COV="llvm-cov-$major"
    elif [[ $major == 22 ]] && command -v llvm-profdata-21 >/dev/null && command -v llvm-cov-21 >/dev/null; then
        # LLVM 21 and 22 read the same raw profile format. LLVM 23 rejects it.
        export LLVM_PROFDATA=llvm-profdata-21 LLVM_COV=llvm-cov-21
    fi
fi
python3 scripts/coverage.py
echo 'All automated tests and builds passed.'
