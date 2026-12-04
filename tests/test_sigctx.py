# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
import os
import subprocess

import pytest


def probe():
    return os.environ["LAAVAT_PROBE"]


def sign_many():
    return os.environ["LAAVAT_SIGN_MANY"]


@pytest.mark.parametrize("argv", [
    [],
    ["only-ref"],
    ["ref", "count", "pss", "extra"],
    ["ref", "not-a-number"],
    ["ref", "-1"],
    ["ref", ""],
    ["ref", "2x"],
    ["ref", "2", "bogus"],
])
def test_sign_many_usage(argv):
    # Usage errors fail before any key is touched, so no fixture files needed.
    r = subprocess.run([sign_many(), *argv], capture_output=True, text=True)
    assert r.returncode == 2, r.stdout + r.stderr
    assert r.stderr == "usage: sign-many <ref.pem> <count> [pss]\n", r.stderr


def test_dup_sigctx_finalizes_both_with_equal_bytes(signer, tmp_path):
    # Init, one update, dup the context, final both: the two signatures must
    # be byte-equal (PKCS#1 v1.5 is deterministic), each final its own request.
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([probe(), "dup-sigctx", str(s.ref)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    first, second = s.calls()
    assert first["data_sha256"] == second["data_sha256"]
    assert not list((tmp_path / "t").iterdir())


def test_small_sigbuf_is_refused_cleanly(signer, tmp_path):
    # A one-shot sign into a buffer one byte short of the size query must fail
    # with the provider's size error before any request goes out.
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([probe(), "small-sigbuf", str(s.ref)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "the signature buffer is 255 bytes; 256 needed" in r.stderr, r.stderr
    assert s.calls() == []
    assert not list((tmp_path / "t").iterdir())


def test_sig_getparams_reports_pad_and_salt(signer):
    # Pad mode and salt length read back as int and string after init with an
    # RSA-2048 key: PSS with "max" resolves to 222. (A pre-key reading is
    # impossible: libcrypto only creates the provider context at init, always
    # with the key, and set/get on a bare context fail silently.)
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([probe(), "sig-getparams", str(s.ref)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == "post-key pad-int=6 pad-str=pss salt-int=222 salt-str=222\n", r.stdout
    assert s.calls() == []


def test_tbs_over_cap_is_refused_without_a_request(signer, tmp_path):
    # 257 one-MiB updates: the 257th crosses the 256 MiB cap and must fail
    # with the provider's cap error before any request goes out.
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([probe(), "tbs-over-cap", str(s.ref)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "data to sign exceeds 256 MiB" in r.stderr, r.stderr
    assert s.calls() == []
    assert not list((tmp_path / "t").iterdir())


def test_undersized_algorithm_id_readback_is_refused(cnf, ref_for):
    # A 1-byte buffer for the signature algorithm ID must fail the get
    # (the probe first proves a roomy readback succeeds, so the refusal
    # is about the size); no request goes out and nothing is signed.
    conf = cnf()
    r = subprocess.run([probe(), "sig-algid-smallbuf", ref_for("rsa2048"), conf],
                       capture_output=True, text=True)
    assert r.returncode == 1, r.stdout + r.stderr
    assert r.stdout == "algid-smallbuf refused\n", r.stdout


def test_echild_is_reported_accurately_and_cleans_up(signer, tmp_path):
    # With SA_NOCLDWAIT the child is already reaped when waitpid runs, so the
    # wait fails with ECHILD; the provider must say the tool ended (not the
    # generic "cannot wait") and still remove its private directory.
    s = signer("rsa2048")
    r = subprocess.run([probe(), "sigchld-echild", str(s.ref), str(s.cnf)],
                       capture_output=True, text=True, env=s.env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "signing-tool ended while waiting" in r.stderr, r.stderr
    assert "cannot wait for signing-tool" not in r.stderr, r.stderr
    assert len(s.calls()) == 1
    assert not list((tmp_path / "t").iterdir())
