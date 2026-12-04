# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
import os
import re


def test_provider_is_listed_and_active(cnf, openssl):
    expected = os.environ["LAAVAT_EXPECTED_VERSION"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", expected), f"not semver X.Y.Z: {expected!r}"
    r = openssl(["list", "-providers", "-verbose"], cnf())
    assert r.returncode == 0, r.stderr
    # The laavat stanza: a "laavat" header line, then "key: value" detail
    # lines until the next colon-less header. Its version field must equal
    # the expected version exactly (no prefix matching of another provider).
    block = []
    in_block = False
    for line in r.stdout.splitlines():
        if re.fullmatch(r"\s*laavat\s*", line):
            in_block = True
            continue
        if in_block and re.fullmatch(r"\s*[^:\s][^:]*\s*", line):
            break
        if in_block:
            block.append(line)
    assert in_block, f"no laavat provider block in:\n{r.stdout}"
    versions = []
    for line in block:
        m = re.fullmatch(r"\s*version:\s*(\S+)\s*", line)
        if m:
            versions.append(m.group(1))
    assert versions == [expected], f"laavat version {versions!r} != {expected!r}:\n{r.stdout}"
    assert any("LAAVAT Provider" in line for line in block), f"no LAAVAT name in:\n{r.stdout}"
    assert r.stdout.count("status: active") == 2


def test_default_provider_still_works(cnf, openssl):
    assert openssl(["dgst", "-sha256"], cnf(), input=b"x").returncode == 0
