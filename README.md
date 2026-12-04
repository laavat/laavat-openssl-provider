# laavat-openssl-provider

An OpenSSL 3 provider (module `laavat.so`, provider name `laavat`) that loads
"LAAVAT KEY REFERENCE" PEM files in place of private keys and signs by running
signing-tool. Requires OpenSSL 3.0 or later. MIT licensed.

It loads key reference files, exposes their public keys and makes RSA
(PKCS#1 v1.5 or PSS) and ECDSA signatures through signing-tool.

## Quick start

You need signing-tool 3.12.0 or later (it has `imagesigning envelope
signature` and `product keyref`) and a DigestSigning operation with one of
the keys below.

1. Write a key reference for the operation (it holds the ids and the public
   key, no secret — custMpk.pem IS that key reference, not a private key;
   signing with it runs remotely). `--fingerprint` makes the command fail
   unless the key's DER SubjectPublicKeyInfo has that SHA-256:

        signing-tool -c -a https://laavat.example/api/v1 -t @/run/secrets/laavat-token \
            product keyref -P <productId> --operid <operationId> -O custMpk.pem \
            [--fingerprint <sha256>]

2. Build and install the provider; `laavat.so` lands in OpenSSL's
   `modulesdir` (`pkg-config --variable=modulesdir libcrypto`):

        meson setup build && meson compile -C build && meson install -C build

   Or skip the install and point at the built module with
   `module = /path/to/build/laavat.so` in the provider's section.

3. Write an `openssl.cnf` as in [Configuration](#configuration) and use it:

        export OPENSSL_CONF=/path/to/openssl.cnf
        openssl dgst -sha256 -sign custMpk.pem -out data.sig data

## Supported keys and algorithms

| key                       | signature                        | digests                   |
|---------------------------|----------------------------------|---------------------------|
| RSA 2048, 3072, 4096 bits | PKCS#1 v1.5 (the default) or PSS | SHA-256, SHA-384, SHA-512 |
| EC P-256, P-384, P-521    | ECDSA, DER-encoded               | SHA-256, SHA-384, SHA-512 |

RSA-PSS is chosen with `rsa_padding_mode:pss` (for example `openssl dgst
-sigopt rsa_padding_mode:pss`, `openssl req -sigopt ...`). The MGF1 digest is
always the signature digest; asking for another one (`rsa_mgf1_md`) fails
with "MGF1 digest must be the signature digest". `rsa_pss_saltlen` and
`rsa_mgf1_md` are refused unless PSS padding was chosen first, as in the
default provider. `rsa_pss_saltlen` takes a
number or a rule, and the provider sends signing-tool the resulting number
(hLen is the digest size, emLen = ceil((modBits - 1) / 8)):

| `rsa_pss_saltlen`       | salt length                    |
|-------------------------|--------------------------------|
| not set, `digest` (-1)  | hLen                           |
| `auto` (-2), `max` (-3) | emLen - hLen - 2               |
| `auto-digestmax` (-4)   | min(hLen, emLen - hLen - 2)    |
| a number n, 1-65535     | n, if at most emLen - hLen - 2 |

For example RSA-4096 with SHA-512 and `max` gives 446. Anything else is
refused before any request is made: 0, numbers below -4 or above 65535,
and anything that is neither a rule nor a number fail with "PSS salt
length ... is not valid". 0 is refused because the server treats it as
unset, so the provider refuses fast instead of signing with an
unintended salt length. A salt length that fits the range but not the
key (a number above emLen - hLen - 2, or `digest` when hLen alone is
too long for the key) fails at signing time with "PSS salt length ...
is too long for the key", also before any request. ECDSA keys refuse
padding and PSS options.

## Key reference files

A key reference names a LAAVAT signing key without containing it:

    -----BEGIN LAAVAT KEY REFERENCE-----
    (base64 DER)
    -----END LAAVAT KEY REFERENCE-----

    SEQUENCE {
        version      INTEGER (1),
        productId    UTF8String,
        operationId  UTF8String,
        publicKey    SubjectPublicKeyInfo
    }

signing-tool writes these files. With the provider loaded, any OpenSSL command
that reads a private key file accepts one, for example
`openssl pkey -in key.ref.pem -pubout` prints the embedded public key. The
private key never exists locally, so writing it out (`openssl pkey -in
key.ref.pem`) fails.

A reference is refused, with a "bad key reference" error naming the reason,
unless it is strict DER with no trailing bytes, `version` is 1, both ids are
1-128 characters of `[A-Za-z0-9._-]` not starting with `-`, and the key is RSA
2048, 3072 or 4096 bits or EC on P-256, P-384 or P-521. The PEM block must have
no header lines. These limits are enforced when the reference is loaded (see
[Supported keys and algorithms](#supported-keys-and-algorithms)).

## Configuration

Load the provider next to the default provider in `openssl.cnf` and give its
section the signing-tool settings:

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
    # module = /path/to/build/laavat.so    (when laavat.so is not installed in modulesdir)
    api-url = https://laavat.example/api/v1
    token-file = /run/secrets/laavat-token

| openssl.cnf           | environment                  | meaning                                                         |
|-----------------------|------------------------------|-----------------------------------------------------------------|
| `signing-tool`        | `LAAVAT_SIGNING_TOOL`        | the program to run; default `signing-tool`, looked up in `PATH` |
| `signing-tool-config` | `LAAVAT_SIGNING_TOOL_CONFIG` | a signing-tool configuration file (`-n`)                        |
| `api-url`             | `LAAVAT_API_URL`             | the LAAVAT API (`-c -a`)                                        |
| `token-file`          | `LAAVAT_TOKEN_FILE`          | the API token file (`-t @file`); required with `api-url`        |
| `approver-token-file` | `LAAVAT_APPROVER_TOKEN_FILE` | an approver token file (`--approver-token @file`)               |
| `wait-timeout`        | `LAAVAT_SIGN_TIMEOUT`        | seconds to wait for approval, 1-6 digits (`--wait-timeout`)     |
|                       | `LAAVAT_SIGN_NAME`           | the request's name (`-N`)                                       |
|                       | `LAAVAT_SIGN_DESC`           | the request's description (`-D`)                                |
|                       | `LAAVAT_SIGN_METADATA`       | the request's metadata (`--metadata`)                           |

Exactly one of `signing-tool-config` and `api-url` must be set. The token
files must be readable regular files; otherwise signing fails with
"token-file is not a readable file" (or "approver-token-file ...") without
running signing-tool and without repeating the value. The
environment, read for every signature, overrides `openssl.cnf`; a variable
that is set but empty unsets the value. Tokens are only ever passed to
signing-tool as `@file`, never as values. The settings are checked when a
signature is made; a bad combination fails it with "invalid settings".

## How a signature is made

Any OpenSSL command that signs with a private key file signs with a key
reference, for example

    openssl dgst -sha256 -sign key.ref.pem -out data.sig data
    openssl req -new -x509 -key key.ref.pem -sha512 -config cert.cfg -out cert.pem

The provider collects the data to sign in memory (at most 256 MiB) and, when
the signature is asked for, makes one request:

1. creates a private directory `$TMPDIR/laavat-provider-XXXXXX` (`/tmp`
   without `TMPDIR`) and writes the data to `tbs.bin` in it;
2. runs, without a shell,

        signing-tool { -n <config> [-t @<token-file>] | -c -a <api-url> -t @<token-file> }
          imagesigning envelope signature -P <productId> --operid <operationId>
          -F <dir>/tbs.bin -O <dir>/signature.bin --state-dir <dir>/state
          --hash SHA256|SHA384|SHA512 [--padding PSS --salt-length <n>]
          [--approver-token @<file>] [--wait-timeout <s>] [-N <name>] [-D <desc>] [--metadata <md>]

   with the ids from the key reference, the environment without
   `OPENSSL_CONF` and `OPENSSL_MODULES` and with
   `LAAVAT_PROVIDER_DEPTH=1`, and signing-tool's standard output sent to
   standard error, so it never mixes with what the OpenSSL command
   writes, and `/dev/null` as its standard input (a signer that needs
   its own module directory sets it in its own launcher);
3. takes `signature.bin` when signing-tool exits 0, and returns it only if it
   verifies with the public key in the key reference (and, for RSA, is
   exactly the modulus size, as RFC 8017 requires);
4. removes the directory, whatever happened (best-effort — see Cleanup below).

Only SHA-256, SHA-384 and SHA-512 are accepted; another digest fails before
any request. Asking for the signature size makes no request. Any failure
(signing-tool missing, exiting non-zero, killed, writing no signature or one
that does not verify) fails the OpenSSL operation; nothing is ever signed
locally. The provider refuses to sign when `LAAVAT_PROVIDER_DEPTH` is set, so
a signing-tool that itself uses OpenSSL with this provider cannot loop.

## Security

**The provider only forwards the approver token; it enforces no
approval.** `approver-token-file` (`LAAVAT_APPROVER_TOKEN_FILE`)
controls one thing: whether `--approver-token @file` is passed to
signing-tool. It says nothing about whether approval credentials
exist on the host or whether the service demands a second human —
four-eyes enforcement belongs to credential provisioning (keep
approver tokens off build hosts, so the token that requests a
signature can never also approve it) and to service policy (the
service decides when a request waits for another person's approval).
Bound the wait with `wait-timeout` (`LAAVAT_SIGN_TIMEOUT`, 1-6
digits, passed through as signing-tool's `--wait-timeout`).

**The endpoint and launcher settings are as sensitive as the tokens.**
The environment overrides `openssl.cnf` for every setting and is read
fresh for every signature, so whoever can set `LAAVAT_API_URL`,
`LAAVAT_SIGNING_TOOL`, `LAAVAT_SIGNING_TOOL_CONFIG` or the token paths
— or edit `openssl.cnf`, or the `PATH` that resolves the default
`signing-tool` — chooses where signatures are requested and under which
identity. Give those writers exactly the trust you give token readers.
Tokens are only ever passed as `@file`, never as values, and a token
pasted where its file belongs is refused without being echoed. Strict
deployments pin every setting in `openssl.cnf` and clear `LAAVAT_*`
from the signing environment; a variable that is set but empty unsets
the value, and unsetting a required setting fails the signature with
"invalid settings" before any request.

**Pin the key reference at creation (trust on first use).** The
provider trusts the reference file it is given: it sends the ids from
the file and checks every returned signature against the embedded
public key, so a swapped-but-valid reference would sign as another
operation without complaint. Record the operation key's SPKI SHA-256
on first sighting, create later references with `--fingerprint` so a
different key fails the command, pin the fingerprint in the build, and
keep the reference file itself under the same integrity control as the
other build inputs.

## Limits

- **Every rebuild signs again.** `openssl req -x509` puts a random serial in
  each certificate, so each U-Boot recompile makes new requests; an
  interrupted build cannot resume an old one. Yocto's sstate avoids
  re-signing when nothing changed.
- **LAAVAT signs a digest without seeing the certificate.** The subject,
  `swrv` and debug fields shown to approvers come from the build machine and
  are not enforced by the service. A compromised build machine could get a
  debug-unlock certificate signed.
- **The provider is security-relevant C.** It is kept small, and the key
  reference decoder is mutation-fuzzed: 500 seeded byte mutations (flip,
  insert, delete, truncate) must each refuse cleanly or load as a usable
  public key, never crash.
- **No pre-hashed signing.** Only whole-data signing (`EVP_DigestSign*`:
  `openssl dgst -sign`, `req`, `x509`, `cms`, mkimage) is supported; signing a
  digest (`openssl pkeyutl -sign`, `EVP_PKEY_sign`) fails.
- **At most 256 MiB of data per signature**, held in memory until the
  signature is asked for.
- **Verifying needs the public key, not the reference.** `openssl dgst
  -verify custMpk.pem` fails (the reference cannot be used to verify). Extract
  the public key first, then verify with it:

        openssl pkey -in custMpk.pem -pubout -out custMpk.pub.pem
        openssl dgst -sha256 -verify custMpk.pub.pem -signature data.sig data

  (`signing-tool product getpubkey -P <productId> --operid <operationId> -O
  custMpk.pub.pem` fetches the same key from LAAVAT.)
- **mkimage signs again when the `-K` device tree is full.** mkimage grows
  the file and repeats the whole signing, which makes another request; give
  the device tree room up front (`dtc -p 4096`).

`openssl cms -sign -signer cert.pem -inkey key.ref.pem` works with OpenSSL
3.0 and 3.5 (tested on 3.0.13, 3.5.7 and 3.5.9).

## Behavior catalog

Every refusal below fails the OpenSSL operation without a signing
request unless noted; nothing is ever signed locally.

| refused input                                                        | error                                                        |
|----------------------------------------------------------------------|--------------------------------------------------------------|
| PSS salt 0, below -4, above 65535, or neither a rule nor a number    | "PSS salt length ... is not valid", at set time              |
| salt length that fits the range but not the key                      | "PSS salt length ... is too long for the key", at sign time  |
| `wait-timeout` not 1-6 digits (`1000000`, `10m`)                     | "invalid settings" (`0`-`999999` pass through verbatim)      |
| both or neither of `signing-tool-config`/`api-url`; `api-url` without `token-file` | "invalid settings" naming the combination |
| token or approver file missing, a directory, or unreadable           | "... is not a readable file", without echoing the value      |
| signing-tool missing or unrunnable                                   | "cannot run signing-tool ..."                                |
| key reference failing any rule, or DER over 16384 bytes              | "bad key reference: ..." naming the reason                  |
| digest outside SHA-256, SHA-384, SHA-512                             | "digest ... is not supported" (below 4.0; on 4.0 libcrypto refuses first with "invalid digest") |
| data over 256 MiB (exactly 256 MiB signs)                            | "data to sign exceeds 256 MiB"                               |
| RSA signature of the wrong size; ECDSA over the maximum, empty, a symlink, or not verifying | refused after the request: "signing-tool failed" / "bad signature ..." |
| `LAAVAT_PROVIDER_DEPTH` set (signing inside signing-tool)            | "refusing to sign inside signing-tool"                       |
| pre-hashed signing (`openssl pkeyutl -sign`, `EVP_PKEY_sign`)        | refused: only whole-data signing is offered                  |
| private key export                                                   | "private key cannot be exported ..."                         |

The surrounding rules, each pinned by tests:

- **PATH.** A `signing-tool` value containing `/` runs as given;
  otherwise the program is resolved through `PATH`, like a shell.
- **Symlinks.** Token and approver files are followed through symlinks
  (Docker-secrets layouts work); `signature.bin` is never read through
  a symlink, traversal below the cleanup root never follows one (the
  root itself is reopened by pathname — see Cleanup), and the temp
  files are created exclusive.
- **Cleanup.** Removing the private directory is best-effort: a
  verified signature is never failed over tmp hygiene, since failing
  would send the caller back for another human-approved signing
  request. The cleanup root is reopened and removed by pathname, so
  the parent `TMPDIR` must be sticky with a trusted owner (the
  directory owner can remove entries despite the sticky bit) and
  trusted ancestors; traversal below the root never follows a
  symlink. Past the 256-level ceiling the directory can survive, and
  repeated failures can accumulate owner-only 0700 tmpdirs — the
  provider gives no tmpwatch guarantee for a caller-configured
  `TMPDIR`.
- **Key duplication.** `EVP_PKEY_dup` of a loaded key works and the
  copy signs with the same remote ids; a copy without the public half
  is refused. `has()` reports the key present for every selection,
  including private — the `openssl` key loader gates every key
  reference flow on it — and private material stays protected at
  export instead.
- **Threads and the environment.** Settings come from the environment
  fresh for every signature and the child's environment is snapshotted
  per call; the provider takes no locks around the environment, so the
  process must not mutate it (`setenv`/`unsetenv`/`putenv`)
  concurrently with signing — the same rule `getenv` itself has. All
  shared tables are constant, per-signature state lives in the
  signature context and on the stack, and loaded keys are immutable
  with an atomic reference count. Proven concurrency is 8 parallel
  signing processes and 100 sequential signatures in one process, each
  signature in its own fresh temp dir.
- **Waiting for signing-tool.** The wait retries on `EINTR`; `ECHILD`
  — the application reaps its own children, for example with
  `SA_NOCLDWAIT` — reports "signing-tool ended while waiting", which
  is accurate because nothing is then alive to leak. Anything else is
  unreachable with the wait as made.
- **FIT images.** The provider signs one TBS per operation and treats
  each independently: a multi-artifact flow makes one signing request
  per signature (`test_mkimage_signs_a_fit` pins two calls total:
  the setup certificate plus exactly one for the FIT image itself).
  A build that signs a kernel FIT and a separate initramfs FIT makes one
  request per image; in Yocto builds,
  [meta-laavat](https://github.com/laavat/meta-laavat) signs both.

## Build

    meson setup build
    meson compile -C build

Options:

- `-Dpython=/path/to/python` selects the interpreter that runs the
  test suite (default `python3`); CI proves an absolute path works end
  to end and that a missing one fails configure clearly.
- Hardening is on by default for optimized builds (anything but
  `-Doptimization=0`): PIE, `-fstack-protector-strong`, RELRO +
  BIND_NOW, and `-D_FORTIFY_SOURCE=2` at levels 1, 2, 3, s and g (a
  caller- or toolchain-supplied `_FORTIFY_SOURCE` is kept as is).
- Sanitizers, coverage, and the analyzer run through the matrix (see
  Test); the direct invocations are
  `meson setup -Db_sanitize=address,undefined`,
  `meson setup -Db_coverage=true` (then `gcovr ... --fail-under-line
  100`), and `meson setup -Doptimization=2 -Dc_args=-fanalyzer` (zero
  warnings; `werror=true` turns any warning into a build failure).

The provider needs libcrypto 3.0 or later; on 1.1.1 `meson setup`
fails, and the `bullseye-neg` matrix entry asserts it fails on the
dependency version mismatch (found 1.1.1w, need >=3.0). The reported
provider version is `meson.build`'s project
version, compiled in as `LV_VERSION`; the load test asserts it is
`X.Y.Z` and matches `LAAVAT_EXPECTED_VERSION`.

## Test

Tests run inside containers; the repository is mounted read-only:

    ci/test-in-container.sh                   # full matrix (default)
    ci/test-in-container.sh trixie fedora     # selected entries
    ci/test-in-container.sh --rebuild trixie  # force a fresh image
    ci/test-in-container.sh --release         # full matrix, unfiltered (release gate)
    ci/test-in-container.sh --in-image=trixie # one entry inside its own base image (CI)

`--in-image` is for CI systems that start the entry's pinned base image
themselves: it installs the dependencies (`ci/install-deps.sh`), checks the
OpenSSL versions and, when `CI_JOB_IMAGE` is set, that the image is the pinned
one, then runs the suite or the negative gate. The trixie extras need a
container CLI and run only in the full matrix.

Each entry pins its base image by digest and asserts the OpenSSL version
inside the built image, so drift fails loudly:

| entry        | base            | OpenSSL                        | also runs                                              |
|--------------|-----------------|--------------------------------|--------------------------------------------------------|
| jammy        | ubuntu:22.04    | 3.0.2 (floor)                  |                                                        |
| alpine319    | alpine:3.19     | 3.1.8                          |                                                        |
| trixie       | debian:trixie   | 3.5.9 (current)                | install smoke, `-Dpython` variants, sanitize, coverage, fanalyzer |
| fedora       | fedora:latest   | 4.0.3 (newest)                 |                                                        |
| bullseye-neg | debian:bullseye | 1.1.1 (negative: setup must fail on the libcrypto version mismatch) |                                          |

OpenSSL floor: full functionality needs libcrypto 3.0.13 or later.
3.0.0–3.0.12 work except the flows where libcrypto itself demands
private-key export (`cms -sign` with `-signer`/`-inkey`, `x509 -req` with
`-CAkey`): those libcrypto versions run `X509_check_private_key` where
3.0.13+ does not, and private material can never be exported, so no
provider-side accommodation exists. The two affected tests skip below
3.0.13 with that reason.

The digests above are amd64 digests recorded 2026-11-18; re-pin on
purpose, never silently. To re-pin an entry: pull the base image, note
the new digest, rebuild the entry and record `openssl version` inside
it, then update that entry's `entry_spec` line in
`ci/test-in-container.sh` (base, digest, and expected-version regexp
together). The OpenSSL versions in the table above are recorded from
CI; re-record them alongside the `entry_spec` on re-pin.

The trixie entry additionally runs an install smoke test (`DESTDIR` install,
load from the installed modulesdir, one sign), the `-Dpython` variants
(absolute path end to end, plus failure forms that must fail configure
clearly), and three analysis jobs:

- `sanitize`: the full suite under ASan/UBSan with leak detection
  (`-Db_sanitize=address,undefined`, `ASAN_OPTIONS=detect_leaks=1`,
  UBSan aborting on error; the valgrind tests skip there by design).
- `coverage`: the full suite under gcov with a gcovr gate of 100% of
  non-excluded lines (every `GCOV_EXCL_LINE` carries its reason in
  `src/`); branch coverage is reported, not gated.
- `fanalyzer`: a `-Doptimization=2 -Dc_args=-fanalyzer` build with zero
  warnings.

Valgrind (`--leak-check=full`, definite leaks fatal) covers all seventeen
`probe` subcommands, `sign-many` on every supported key type, and one
RSA PKCS#1 (certificate), one RSA-PSS and one ECDSA CLI flow; entries
without valgrind (Alpine on musl has none) skip those tests.

`CONTAINER_CLI` overrides auto-detect (docker first if its daemon responds,
else podman); `PYTEST_ADDOPTS` is passed through to pytest (dev default),
while `--release` refuses to run when it is set, so the recorded release
run is unfiltered. Each entry's pass/skip totals print at the end, and
cached images are keyed by a hash of the build inputs, so a stale image
is rebuilt, never silently reused.

## Release checklist

1. Bump the version in `meson.build` (`project()` version); it is the
   single source — the provider reports it and the load test asserts
   it is `X.Y.Z`.
2. Full matrix green: `ci/test-in-container.sh --release` with no entry
   arguments runs all five entries unfiltered, including the negative
   one and the trixie analysis jobs.
3. Re-pin any base image that moved only on purpose (procedure above);
   never commit a drifted digest silently.
4. Tag the release (`git tag vX.Y.Z`) and write notes from the
   behavior changes since the previous tag.
