#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
# Container compatibility matrix: build and test the provider against several
# OpenSSL versions. Each entry pins its base image by digest and asserts the
# openssl version inside the built image, so base-image drift fails loudly
# instead of silently testing something else.
# Usage: ci/test-in-container.sh [--rebuild] [--release] [entry...]   (default: all entries)
#        ci/test-in-container.sh --in-image=<entry>
#   --in-image runs one entry inside the current container, for CI systems
#   that start the entry's pinned base image themselves: it installs the
#   dependencies, checks the OpenSSL versions and the image digest (against
#   CI_JOB_IMAGE when set), and runs the suite or the negative gate. The
#   extras (smoke, sanitize, coverage, ...) need the container CLI and run
#   only in the full matrix.
# Env: CONTAINER_CLI overrides auto-detect (docker first if its daemon
#      responds, else podman); PYTEST_ADDOPTS is passed through to pytest,
#      but --release refuses to run when it is set (unfiltered release run).
# Images are tagged with a short hash of the build inputs (Containerfile,
# this script, entry spec), so a stale image is rebuilt, never reused.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)

detect_cli() {
    CLI=${CONTAINER_CLI:-}
    if [ -z "$CLI" ]; then
        if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
            CLI=docker
        elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
            CLI=podman
        else
            echo "error: neither 'docker info' nor 'podman info' works;" \
                "start a daemon or set CONTAINER_CLI" >&2
            exit 1
        fi
    fi
}

ALL="jammy alpine319 trixie fedora bullseye-neg"

# entry -> "base|digest|expected openssl version regexp|kind|extras"
entry_spec() {
    case $1 in
        jammy) echo 'ubuntu:22.04|sha256:9abcaffc92a5279fff3a6a41635c0800ea33e528425fb389658806476e7defde|^OpenSSL 3\.0\.|std|' ;;
        alpine319) echo 'alpine:3.19|sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1|^OpenSSL 3\.1\.|std|' ;;
        trixie) echo 'debian:trixie|sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6|^OpenSSL 3\.5\.|std|smoke,python,sanitize,coverage,fanalyzer' ;;
        fedora) echo 'fedora:latest|sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c|^OpenSSL 4\.0\.|std|' ;;
        bullseye-neg) echo 'debian:bullseye|sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9|^OpenSSL 1\.1\.1|neg|' ;;
        *) echo "error: unknown entry '$1' (want one of: $ALL)" >&2; exit 1 ;;
    esac
}

# entry -> pinned image reference (registry/name@digest)
image_ref() {
    _ir=$(entry_spec "$1") || exit 1
    _ir_base=${_ir%%|*}
    _ir_rest=${_ir#*|}
    case $_ir_base in
        */*) ;;
        *) _ir_base=docker.io/library/$_ir_base ;;
    esac
    echo "$_ir_base@${_ir_rest%%|*}"
}

usage() {
    echo "usage: $0 [--rebuild] [--release] [entry...]"
    echo "       $0 --in-image=<entry>"
    echo "entries (default: all): $ALL"
    for e in $ALL; do
        echo "  $e: $(entry_spec "$e" | cut -d'|' -f1)"
    done
}

REBUILD=0
RELEASE=0
IN_IMAGE=""
ENTRIES=""
ENTRIES_GIVEN=0
for arg in "$@"; do
    case $arg in
        --rebuild) REBUILD=1 ;;
        --release) RELEASE=1 ;;
        --in-image=*) IN_IMAGE=${arg#--in-image=}; entry_spec "$IN_IMAGE" >/dev/null ;;
        -h|--help) usage; exit 0 ;;
        *) entry_spec "$arg" >/dev/null; ENTRIES="$ENTRIES $arg"; ENTRIES_GIVEN=1 ;;
    esac
done
if [ -z "$ENTRIES" ]; then ENTRIES=" $ALL"; fi
if [ "$RELEASE" = 1 ] && [ -n "${PYTEST_ADDOPTS:-}" ]; then
    echo "error: --release refuses to run with PYTEST_ADDOPTS set (release runs must be unfiltered)" >&2
    exit 1
fi
if [ "$RELEASE" = 1 ] && [ "$ENTRIES_GIVEN" = 1 ]; then
    echo "error: --release requires the full matrix (no entry arguments)" >&2
    exit 1
fi

pytest_env() {
    if [ -n "${PYTEST_ADDOPTS:-}" ]; then
        printf '%s' "-e PYTEST_ADDOPTS"
    fi
}

# Split $1 (a version like 3.0.2 or 1.1.1w) into _sv_maj/_sv_min/_sv_pat
# (digit strings) and _sv_suf (any remainder, e.g. the 'w'). Fails on
# empty or malformed input.
split_version() {
    _sv=$1
    _sv_maj=; _sv_min=; _sv_pat=; _sv_suf=; _sv_rest=
    [ -n "$_sv" ] || return 1
    case "$_sv" in
        *.*.*) ;;
        *) return 1 ;;
    esac
    _sv_maj=${_sv%%.*}
    _sv_rest=${_sv#*.}
    _sv_min=${_sv_rest%%.*}
    _sv_rest=${_sv_rest#*.}
    _sv_pat=${_sv_rest%%[!0-9]*}
    _sv_suf=${_sv_rest#"$_sv_pat"}
    case "$_sv_maj" in ''|*[!0-9]*) return 1 ;; esac
    case "$_sv_min" in ''|*[!0-9]*) return 1 ;; esac
    case "$_sv_pat" in ''|*[!0-9]*) return 1 ;; esac
    return 0
}

# Exact version equality for the CLI/pkg-config cross-check: both sides
# must parse as major.minor.patch, the three fields compare numerically
# (so 3.0.2 never equals 3.0.20), and any suffix compares exactly.
# Empty or malformed input fails.
versions_match() {
    _va=$1; _vb=$2
    [ -n "$_va" ] || return 1
    [ -n "$_vb" ] || return 1
    split_version "$_va" || return 1
    _va_maj=$_sv_maj; _va_min=$_sv_min; _va_pat=$_sv_pat; _va_suf=$_sv_suf
    split_version "$_vb" || return 1
    [ "$_va_maj" -eq "$_sv_maj" ] || return 1
    [ "$_va_min" -eq "$_sv_min" ] || return 1
    [ "$_va_pat" -eq "$_sv_pat" ] || return 1
    [ "$_va_suf" = "$_sv_suf" ] || return 1
    return 0
}

# Three-way version gate: the CLI token (field 2 of `openssl version`),
# the runtime libcrypto token (its `Library: OpenSSL ...` suffix), and
# the pkg-config (configure-time) version must all agree exactly via
# versions_match, and each must satisfy the entry's expected regexp, so a
# mismatched dev/runtime pair (headers 3.0.2 + .so 3.0.20) fails loudly.
# Modern OpenSSL (3.x/4.x) always prints the `Library:` suffix, so a
# missing or empty runtime field fails. Only the legacy 1.1.1 format
# with NO `Library:` field at all falls back to the CLI token as the
# runtime version; an explicitly present-but-empty/malformed field fails
# on every version, legacy included.
check_versions() {
    _cv_got=$1; _cv_libver=$2; _cv_expect=$3
    _cv_cli=$(printf '%s\n' "$_cv_got" | cut -d' ' -f2)
    [ -n "$_cv_cli" ] || return 1
    _cv_run=$(printf '%s\n' "$_cv_got" | sed -n 's/.*Library: OpenSSL \([^ )]*\).*/\1/p')
    if [ -z "$_cv_run" ]; then
        case "$_cv_got" in
            *Library:*) return 1 ;;
        esac
        case "$_cv_cli" in
            1.1.1*) _cv_run=$_cv_cli ;;
            *) return 1 ;;
        esac
    fi
    printf 'OpenSSL %s\n' "$_cv_cli" | grep -qE "$_cv_expect" || return 1
    printf 'OpenSSL %s\n' "$_cv_run" | grep -qE "$_cv_expect" || return 1
    printf 'OpenSSL %s\n' "$_cv_libver" | grep -qE "$_cv_expect" || return 1
    versions_match "$_cv_cli" "$_cv_libver" || return 1
    versions_match "$_cv_cli" "$_cv_run" || return 1
    versions_match "$_cv_libver" "$_cv_run" || return 1
    return 0
}

# A totals row counts only when it is an anchored pytest summary line
# with a POSITIVE pass count. A bare Meson `1/1 pytest OK` line carries
# no test counts, so it can never satisfy this: an all-skipped suite must
# fail the gate, never go green.
is_passing_summary() {
    printf '%s\n' "$1" | grep -qE '^=+ [^=]*[0-9]+ passed[^=]* in [0-9.]+s( \([0-9:]+\))? =+$' || return 1
    _ips_n=$(printf '%s\n' "$1" | sed -n 's/.* \([0-9][0-9]*\) passed.*/\1/p')
    case "$_ips_n" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_ips_n" -gt 0 ] || return 1
    return 0
}

# Strict totals parser: select the FINAL pytest summary line first
# (the last anchored `==== ... in Xs ====` line in the log), then
# require a positive pass count within it (`N passed`, N >= 1). An
# earlier passing line can never rescue a failing final summary, and a
# bare Meson `1/1 pytest OK` line is not a summary. Prints the summary
# line, or nothing.
parse_summary() {
    _ps_line=$(printf '%s\n' "$1" | grep -E '^=+ [^=]* in [0-9.]+s( \([0-9:]+\))? =+$' | tail -n 1)
    if [ -n "$_ps_line" ] && ! is_passing_summary "$_ps_line"; then
        _ps_line=
    fi
    printf '%s' "$_ps_line" | sed 's/[[:space:]]*$//'
}

# Every matrix entry must leave its "^entry: " row behind, and every row
# must prove its outcome: a std entry needs an anchored pytest summary
# with a positive pass count (meson-OK-alone, an all-skipped summary, or
# a zero-pass summary fails the gate), while a neg entry needs its
# negative-gate marker. No row may say 'totals unparsed': a failed totals
# write must fail the run, never pass silently. $1 is the totals file,
# $2... are the entries.
verify_totals() {
    _vt_file=$1; shift
    _vt_rc=0
    if grep -q 'totals unparsed' "$_vt_file"; then
        echo "error: at least one entry left its totals unparsed; see per-entry totals above" >&2
        _vt_rc=1
    fi
    for _vt_e in "$@"; do
        _vt_row=$(grep "^$_vt_e: " "$_vt_file" || true)
        if [ -z "$_vt_row" ]; then
            echo "error: [$_vt_e] missing totals row; see per-entry totals above" >&2
            _vt_rc=1
            continue
        fi
        _vt_kind=$(entry_spec "$_vt_e" | cut -d'|' -f4)
        if [ "$_vt_kind" = neg ]; then
            if [ "$_vt_row" != "$_vt_e: negative gate, no suite" ]; then
                echo "error: [$_vt_e] unexpected totals row: $_vt_row" >&2
                _vt_rc=1
            fi
        elif ! is_passing_summary "${_vt_row#"$_vt_e: "}"; then
            echo "error: [$_vt_e] totals row shows no passing pytest summary: ${_vt_row#"$_vt_e: "}" >&2
            _vt_rc=1
        fi
    done
    return $_vt_rc
}

run_negative() {
    e=$1; tag=$2
    set +e
    out=$($CLI run --rm -v "$here:/src:ro,Z" "$tag" \
        sh -c 'meson setup /tmp/build /src' 2>&1)
    rc=$?
    set -e
    if [ $rc -eq 0 ]; then
        echo "error: [$e] NEGATIVE ENTRY PASSED: meson setup succeeded on libcrypto 1.1.1, expected failure" >&2
        exit 1
    fi
    if ! printf '%s\n' "$out" | grep -qF "Invalid version, need 'libcrypto' ['>=3.0'] found '1.1.1w'"; then
        echo "error: [$e] setup failed, but NOT on the libcrypto version mismatch; output was:" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
    echo "[$e] negative OK: meson setup refused the libcrypto version mismatch:"
    printf '%s\n' "$out" | grep -F 'Invalid version' | head -3
    printf '%s: negative gate, no suite\n' "$e" >>"$totals_file" || exit 1
}

run_smoke() {
    e=$1; tag=$2
    # DESTDIR install, load the installed module from its modulesdir, one sign.
    # NOTE: run_entry is invoked in an `if` condition, where POSIX says set -e
    # is ignored (inherited by this function too), so every fallible step
    # below carries an explicit `|| exit 1`.
    # -i feeds the heredoc to sh -s; without it stdin is closed and the script never runs.
    $CLI run -i --rm -v "$here:/src:ro,Z" "$tag" sh -s <<'SMOKE_EOF' || exit 1
set -eu
rm -rf /tmp/smoke-build /tmp/smoke-dest /tmp/smoke
mkdir -p /tmp/smoke/t
meson setup /tmp/smoke-build /src >/tmp/smoke/setup.log 2>&1
DESTDIR=/tmp/smoke-dest meson install -C /tmp/smoke-build >/tmp/smoke/install.log 2>&1
mod=$(find /tmp/smoke-dest -name laavat.so | head -1)
[ -n "$mod" ] || { echo "install smoke: laavat.so missing under DESTDIR"; exit 1; }
moddir=$(dirname "$mod")
echo "install smoke: installed $mod"
# The child signing-tool inherits no OPENSSL_MODULES (the provider scrubs
# it), so no system-provider symlinks are staged here: the tool's own
# libcrypto uses its default module directory.
cat > /tmp/smoke/openssl.cnf <<CNF_EOF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
laavat = laavat_sect
[default_sect]
activate = 1
[laavat_sect]
activate = 1
module = laavat.so
signing-tool = /src/tests/fake_signing_tool.py
api-url = https://laavat.invalid/api/v1
token-file = /tmp/smoke/token
CNF_EOF
if ! OPENSSL_CONF=/tmp/smoke/openssl.cnf OPENSSL_MODULES="$moddir" \
        openssl list -providers 2>/tmp/smoke/list.err | grep -q laavat; then
    echo "install smoke: laavat not loadable from modulesdir $moddir"
    cat /tmp/smoke/list.err
    exit 1
fi
echo "install smoke: provider loads from installed modulesdir"
python3 - <<'PY_EOF'
import sys
sys.path.insert(0, "/src/tests")
from make_keyref import armor, keyref_der
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(65537, 2048)
spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)
open("/tmp/smoke/key.ref.pem", "wb").write(armor(keyref_der("smoke-prod", "smoke-op", spki)))
open("/tmp/smoke/key.pem", "wb").write(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))
open("/tmp/smoke/pub.pem", "wb").write(key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
open("/tmp/smoke/token", "w").write("tok-SECRET")
open("/tmp/smoke/data", "wb").write(b"install-smoke payload" * 64)
PY_EOF
export OPENSSL_CONF=/tmp/smoke/openssl.cnf OPENSSL_MODULES="$moddir"
export FAKE_KEY=/tmp/smoke/key.pem FAKE_LOG=/tmp/smoke/calls.jsonl FAKE_MODE=ok
export TMPDIR=/tmp/smoke/t
openssl dgst -sha256 -sign /tmp/smoke/key.ref.pem -out /tmp/smoke/data.sig /tmp/smoke/data
openssl dgst -sha256 -verify /tmp/smoke/pub.pem -signature /tmp/smoke/data.sig /tmp/smoke/data
echo "install smoke: one sign + verify OK"
SMOKE_EOF
    echo "[$e] install smoke OK"
}

run_python_variants() {
    e=$1; tag=$2
    # Absolute -Dpython must work end to end.
    # shellcheck disable=SC2086
    $CLI run --rm -v "$here:/src:ro,Z" $(pytest_env) "$tag" sh -c \
        'py=$(command -v python3); meson setup -Dpython="$py" /tmp/pyabs-build /src && meson test -C /tmp/pyabs-build --print-errorlogs --verbose' || exit 1
    echo "[$e] -Dpython=<absolute> OK"
    # Failure forms must fail clearly at setup.
    for bad in /nonexistent/python-xyz ''; do
        set +e
        out=$($CLI run --rm -v "$here:/src:ro,Z" "$tag" sh -c \
            'meson setup -Dpython="$1" /tmp/pybad-build /src' sh "$bad" 2>&1)
        rc=$?
        set -e
        if [ $rc -eq 0 ]; then
            echo "error: [$e] -Dpython='$bad' unexpectedly configured fine" >&2
            exit 1
        fi
        if ! printf '%s\n' "$out" | grep -q 'Program .* not found'; then
            echo "error: [$e] -Dpython='$bad' failed unclearly; output was:" >&2
            printf '%s\n' "$out" >&2
            exit 1
        fi
        echo "[$e] -Dpython='$bad' fails clearly OK"
    done
}

run_sanitize() {
    e=$1; tag=$2
    # Full suite under ASan+UBSan+LSan. Uninstrumented hosts that map laavat.so
    # (openssl, mkimage) get LD_PRELOADed libasan via PATH wrappers; python3
    # and dtc (never map our code; both fail LSan on their own leaks) get scrub
    # wrappers instead. mkimage keeps ASan+UBSan but drops LSan: its own 407 B
    # definite exit-time leaks (proven without the provider; it never calls
    # OPENSSL_cleanup) are out of scope. sign-many/probe are instrumented, so
    # they need no preload; pytest itself runs clean. LAAVAT_SANITIZE skips the
    # valgrind tests, which cannot run ASan-instrumented binaries. UBSan
    # aborts (abort_on_error), so a sanitizer finding can never pass as an
    # expected exit-1 refusal the way GCC's plain halt (exit 1) could.
    # NOTE: run_entry is invoked in an `if` condition, where POSIX says set -e
    # is ignored (inherited by this function too), so the docker run below
    # carries an explicit `|| exit 1`.
    # -i feeds the heredoc to sh -s; without it stdin is closed and the script never runs.
    # shellcheck disable=SC2086
    $CLI run -i --rm -v "$here:/src:ro,Z" $(pytest_env) "$tag" sh -s <<'SANITIZE_EOF' || exit 1
set -eu
meson setup -Db_sanitize=address,undefined /tmp/san-build /src
ASAN=$(gcc -print-file-name=libasan.so)
WRAP=/tmp/san-wrap
mkdir -p "$WRAP"
REAL_OSSL=$(command -v openssl); REAL_MK=$(command -v mkimage)
REAL_PY3=$(command -v python3); REAL_DTC=$(command -v dtc)
printf '#!/bin/sh\nexport LD_PRELOAD="%s"\nexec %s "$@"\n' "$ASAN" "$REAL_OSSL" > "$WRAP/openssl"
printf '#!/bin/sh\nexport LD_PRELOAD="%s"\nexport ASAN_OPTIONS=detect_leaks=0:abort_on_error=1\nexec %s "$@"\n' "$ASAN" "$REAL_MK" > "$WRAP/mkimage"
printf '#!/bin/sh\nunset LD_PRELOAD ASAN_OPTIONS UBSAN_OPTIONS LSAN_OPTIONS\nexec %s "$@"\n' "$REAL_PY3" > "$WRAP/python3"
printf '#!/bin/sh\nunset LD_PRELOAD ASAN_OPTIONS UBSAN_OPTIONS LSAN_OPTIONS\nexec %s "$@"\n' "$REAL_DTC" > "$WRAP/dtc"
chmod +x "$WRAP/openssl" "$WRAP/mkimage" "$WRAP/python3" "$WRAP/dtc"
PATH="$WRAP:$PATH" LAAVAT_SANITIZE=1 ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:abort_on_error=1 \
    meson test -C /tmp/san-build --print-errorlogs --verbose
SANITIZE_EOF
    echo "[$e] sanitize OK"
}

run_coverage() {
    e=$1; tag=$2
    # Full suite under gcov, then the gcovr gate: 100% of non-excluded lines
    # (GCOV_EXCL markers carry their reasons in src/), branch coverage
    # reported. Filters are absolute: gcovr anchors relative ones at $PWD.
    # NOTE: same `if`-condition set -e caveat as run_sanitize: explicit `|| exit 1`.
    # -i feeds the heredoc to sh -s; without it stdin is closed and the script never runs.
    # shellcheck disable=SC2086
    $CLI run -i --rm -v "$here:/src:ro,Z" $(pytest_env) "$tag" sh -s <<'COVERAGE_EOF' || exit 1
set -eu
meson setup -Db_coverage=true /tmp/cov-build /src
meson test -C /tmp/cov-build --print-errorlogs --verbose
gcovr --root /src --filter '/src/src/' --txt --output /tmp/cov-lines.txt --fail-under-line 100 /tmp/cov-build
cat /tmp/cov-lines.txt
gcovr --root /src --filter '/src/src/' --txt-metric branch --txt --output /tmp/cov-branch.txt /tmp/cov-build
cat /tmp/cov-branch.txt
COVERAGE_EOF
    echo "[$e] coverage OK"
}

run_fanalyzer() {
    e=$1; tag=$2
    # Zero-warning static analysis gate: werror (from meson.build) turns any
    # -fanalyzer warning into a build failure. -O2 for the stronger analysis.
    $CLI run --rm -v "$here:/src:ro,Z" "$tag" sh -c \
        'meson setup -Doptimization=2 -Dc_args=-fanalyzer /tmp/fan-build /src && meson compile -C /tmp/fan-build' || exit 1
    echo "[$e] fanalyzer OK"
}

run_entry() {
    e=$1
    spec=$(entry_spec "$e")
    oldifs=$IFS; IFS='|'
    # shellcheck disable=SC2086
    set -- $spec
    IFS=$oldifs
    base=$1 digest=$2 expect=$3 kind=$4 extras=${5:-}
    full=$(image_ref "$e")
    ihash=$( (cat "$here/ci/Containerfile"; cat "$here/ci/install-deps.sh"; cat "$here/ci/test-in-container.sh"; entry_spec "$e") \
        | sha256sum | cut -c1-12)
    tag=laavat-ossl-ci:$e-$ihash
    echo "[$e] build-inputs hash: $ihash"

    if [ "$REBUILD" = 1 ] && $CLI image inspect "$tag" >/dev/null 2>&1; then
        $CLI rmi -f "$tag" >/dev/null || exit 1
    fi
    pipflag=
    [ "$e" = bullseye-neg ] && pipflag=1
    if ! $CLI image inspect "$tag" >/dev/null 2>&1; then
        echo "[$e] building $tag from $full"
        $CLI build --pull -t "$tag" --build-arg "BASE=$full" \
            --build-arg "MESON_FROM_PIP=$pipflag" \
            -f "$here/ci/Containerfile" "$here/ci" || exit 1
    fi

    got=$($CLI run --rm "$tag" openssl version)
    if ! printf '%s\n' "$got" | grep -qE "$expect"; then
        echo "error: [$e] VERSION DRIFT: image reports '$got', entry expects /$expect/ (base $full)" >&2
        exit 1
    fi
    echo "[$e] openssl version OK: $got"
    libver=$($CLI run --rm "$tag" sh -c 'pkg-config --modversion libcrypto') || exit 1
    if check_versions "$got" "$libver" "$expect"; then
        echo "[$e] libcrypto OK: pkg-config says $libver, CLI/runtime agree"
    else
        echo "error: [$e] VERSION MISMATCH: CLI/runtime report '$got' but pkg-config libcrypto is '$libver' (entry expects /$expect/)" >&2
        exit 1
    fi

    if [ "$kind" = neg ]; then
        run_negative "$e" "$tag"
        return 0
    fi

    # shellcheck disable=SC2086
    suite_out=$($CLI run --rm -v "$here:/src:ro,Z" $(pytest_env) "$tag" sh -c \
        'meson setup /tmp/build /src && meson test -C /tmp/build --print-errorlogs --verbose' 2>&1) \
        || { printf '%s\n' "$suite_out"; exit 1; }
    printf '%s\n' "$suite_out"
    summary=$(parse_summary "$suite_out")
    [ -n "$summary" ] || summary="totals unparsed"
    printf '%s: %s\n' "$e" "$summary" >>"$totals_file" || exit 1
    echo "[$e] suite OK ($summary)"

    case ",$extras," in
        *,smoke,*) run_smoke "$e" "$tag" ;;
    esac
    case ",$extras," in
        *,python,*) run_python_variants "$e" "$tag" ;;
    esac
    case ",$extras," in
        *,sanitize,*) run_sanitize "$e" "$tag" ;;
    esac
    case ",$extras," in
        *,coverage,*) run_coverage "$e" "$tag" ;;
    esac
    case ",$extras," in
        *,fanalyzer,*) run_fanalyzer "$e" "$tag" ;;
    esac
}

# One entry inside the current container (see the header).
run_in_image() {
    e=$1
    spec=$(entry_spec "$e")
    oldifs=$IFS; IFS='|'
    # shellcheck disable=SC2086
    set -- $spec
    IFS=$oldifs
    expect=$3 kind=$4
    want=$(image_ref "$e")
    if [ -n "${CI_JOB_IMAGE:-}" ]; then
        case "$CI_JOB_IMAGE" in
            "$want"|"${want#docker.io/library/}") ;;
            *) echo "error: [$e] the job runs $CI_JOB_IMAGE, the entry pins $want" >&2; exit 1 ;;
        esac
    fi
    pipflag=
    [ "$e" = bullseye-neg ] && pipflag=1
    MESON_FROM_PIP=$pipflag sh "$here/ci/install-deps.sh" || exit 1
    got=$(openssl version)
    libver=$(pkg-config --modversion libcrypto) || exit 1
    if ! check_versions "$got" "$libver" "$expect"; then
        echo "error: [$e] VERSION DRIFT: '$got', pkg-config libcrypto '$libver', entry expects /$expect/" >&2
        exit 1
    fi
    echo "[$e] openssl version OK: $got (pkg-config $libver)"
    if [ "$kind" = neg ]; then
        set +e
        out=$(meson setup /tmp/build "$here" 2>&1)
        rc=$?
        set -e
        if [ $rc -eq 0 ]; then
            echo "error: [$e] NEGATIVE ENTRY PASSED: meson setup succeeded on libcrypto 1.1.1, expected failure" >&2
            exit 1
        fi
        if ! printf '%s\n' "$out" | grep -qF "Invalid version, need 'libcrypto' ['>=3.0'] found '1.1.1w'"; then
            echo "error: [$e] setup failed, but NOT on the libcrypto version mismatch; output was:" >&2
            printf '%s\n' "$out" >&2
            exit 1
        fi
        echo "[$e] negative OK: meson setup refused the libcrypto version mismatch"
        return 0
    fi
    meson setup /tmp/build "$here" && meson test -C /tmp/build --print-errorlogs --verbose
}

if [ -n "$IN_IMAGE" ]; then
    if [ "$ENTRIES_GIVEN" = 1 ] || [ "$RELEASE" = 1 ] || [ "$REBUILD" = 1 ]; then
        echo "error: --in-image takes no other options or entries" >&2
        exit 1
    fi
    run_in_image "$IN_IMAGE"
    exit $?
fi

detect_cli
echo "container CLI: $CLI"
if [ "$RELEASE" = 1 ]; then echo "release mode: full unfiltered run"; fi
totals_file=$(mktemp /tmp/laavat-matrix-XXXXXX) || exit 1
# Cleanup runs ONLY on exit: INT/TERM exit nonzero immediately, so the run
# can never delete the totals file and then continue writing to its
# pathname (a later `>>` would recreate it outside mktemp).
trap 'rm -f "$totals_file"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
failures=""
for e in $ENTRIES; do
    if (trap - EXIT INT TERM; run_entry "$e"); then
        echo "PASS $e"
    else
        echo "FAIL $e"
        failures="$failures $e"
    fi
done
echo "per-entry totals:"
cat "$totals_file"
# shellcheck disable=SC2086
if ! verify_totals "$totals_file" $ENTRIES; then
    failures="$failures totals"
fi
rm -f "$totals_file"
trap - EXIT INT TERM
if [ -n "$failures" ]; then
    echo "matrix FAILED:$failures" >&2
    exit 1
fi
echo "matrix green:$ENTRIES"
