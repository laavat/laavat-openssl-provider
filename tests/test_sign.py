# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
import json
import os
import shutil
from hashlib import sha256

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512
from cryptography.x509.oid import SignatureAlgorithmOID

from conftest import API_URL, DATA, FAKE_SIGNING_TOOL, OPER, PRODUCT, TOKEN, libcrypto_version, pem_of, strip_dirs

TI_CFG = DATA / "ti-cert.cfg"
DATA_TO_SIGN = b"firmware image\x00\x01\x02" * 100

# test_bad_settings_are_refused: openssl.cnf settings; "TOKEN" stands for the token file.
BOTH_CONFIG_AND_URL = {"signing_tool_config": "/etc/x.ini", "api_url": API_URL, "token_file": "TOKEN"}
NEITHER = {}
URL_WITHOUT_TOKEN = {"api_url": API_URL}
BAD_TIMEOUT_10m = {"api_url": API_URL, "token_file": "TOKEN", "wait_timeout": "10m"}


def contract_argv(s, hash_name):
    return ["-c", "-a", API_URL, "-t", "@" + s.token, "imagesigning", "envelope", "signature",
            "-P", PRODUCT, "--operid", OPER, "-F", "<dir>/tbs.bin", "-O", "<dir>/signature.bin",
            "--state-dir", "<dir>/state", "--hash", hash_name]


def tmpdir_is_empty(tmp_path):
    return not list((tmp_path / "t").iterdir())


def assert_private_dir_used_and_removed(s, tmp_path):
    """Every call's directory was a fresh laavat-provider-XXXXXX in $TMPDIR (mode 0700, tbs.bin
    0600), and it is gone, while what the fake's state symlinks pointed at is untouched."""
    calls = s.calls()
    assert calls
    for call in calls:
        tbs = call["argv"][call["argv"].index("-F") + 1]
        assert tbs.startswith(str(tmp_path / "t") + "/laavat-provider-"), tbs
        assert call["dir_mode"] == 0o700 and call["tbs_mode"] == 0o600, call
    assert tmpdir_is_empty(tmp_path)
    assert sorted(p.name for p in s.outside.iterdir()) == ["keep"]
    assert (s.outside / "keep").read_text() == "keep"


def test_binman_certificate_rsa4096_sha512(signer, openssl, tmp_path):
    s = signer("rsa4096")
    out = tmp_path / "cert.der"
    r = openssl(["req", "-new", "-x509", "-key", s.ref, "-nodes", "-outform", "DER", "-out", out,
                 "-config", TI_CFG, "-sha512"], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    cert = x509.load_der_x509_certificate(out.read_bytes())
    assert cert.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA512
    s.key.public_key().verify(cert.signature, cert.tbs_certificate_bytes, PKCS1v15(), SHA512())
    [call] = s.calls()
    assert call["data_sha256"] == sha256(cert.tbs_certificate_bytes).hexdigest()
    assert strip_dirs(call["argv"]) == contract_argv(s, "SHA512")
    assert call["openssl_conf"] is None and call["depth"] == "1" and TOKEN not in json.dumps(call)
    assert openssl(["verify", "-CAfile", pem_of(out), pem_of(out)], s.cnf, env=s.env).returncode == 0
    assert_private_dir_used_and_removed(s, tmp_path)


def test_dgst_sign_sha256(signer, openssl, tmp_path):
    s = signer("rsa2048")
    out = tmp_path / "sig.bin"
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", out], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(out.read_bytes(), DATA_TO_SIGN, PKCS1v15(), SHA256())
    [call] = s.calls()
    assert bytes.fromhex(call["data"]) == DATA_TO_SIGN
    assert strip_dirs(call["argv"]) == contract_argv(s, "SHA256")
    assert_private_dir_used_and_removed(s, tmp_path)


@pytest.mark.parametrize("option,hash_name,hash_cls", [("-sha384", "SHA384", SHA384), ("-sha512", "SHA512", SHA512)])
def test_dgst_sign_other_digests(option, hash_name, hash_cls, signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", option, "-sign", s.ref], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PKCS1v15(), hash_cls())
    [call] = s.calls()
    assert call["argv"][-2:] == ["--hash", hash_name]


def test_stdout_carries_only_the_signature(signer, openssl, tmp_path):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PKCS1v15(), SHA256())
    assert "fake signing-tool: signing" in r.stderr
    assert len(s.calls()) == 1


def test_environment_overrides_config(signer, openssl):
    s = signer("rsa2048")
    env = dict(s.env, LAAVAT_API_URL="https://other.invalid/api/v1")
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert call["argv"][2] == "https://other.invalid/api/v1"


def test_config_file_mode(signer, openssl, cnf, tmp_path):
    s = signer("rsa2048")
    conf = cnf(signing_tool=FAKE_SIGNING_TOOL, signing_tool_config="/etc/x.ini")
    tail = ["imagesigning", "envelope", "signature", "-P", PRODUCT]
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    token = tmp_path / "other token"
    token.write_text("tok-OTHER")
    env = dict(s.env, LAAVAT_TOKEN_FILE=str(token))
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    plain, with_token = s.calls()
    assert plain["argv"][:7] == ["-n", "/etc/x.ini"] + tail
    assert with_token["argv"][:9] == ["-n", "/etc/x.ini", "-t", "@" + str(token)] + tail


@pytest.mark.parametrize("settings", [BOTH_CONFIG_AND_URL, NEITHER, URL_WITHOUT_TOKEN, BAD_TIMEOUT_10m],
                         ids=["both-config-and-url", "neither", "url-without-token", "bad-timeout-10m"])
def test_bad_settings_are_refused(settings, signer, openssl, cnf, tmp_path):
    s = signer("rsa2048")
    settings = {k: (s.token if v == "TOKEN" else v) for k, v in settings.items()}
    conf = cnf(signing_tool=FAKE_SIGNING_TOOL, **settings)
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1 and "invalid settings" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""
    assert tmpdir_is_empty(tmp_path)


@pytest.mark.parametrize("var", ["LAAVAT_API_URL", "LAAVAT_TOKEN_FILE"])
def test_empty_env_unsets_config(var, signer, openssl, tmp_path):
    # Set-but-empty means unset even when openssl.cnf sets the value.
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=dict(s.env, **{var: ""}),
                input=DATA_TO_SIGN)
    assert r.returncode == 1 and "invalid settings" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""
    assert tmpdir_is_empty(tmp_path)


def test_signing_tool_env_overrides_config(signer, openssl, cnf):
    # LAAVAT_SIGNING_TOOL wins over a cnf signing-tool that cannot run.
    s = signer("rsa2048")
    conf = cnf(signing_tool="/nonexistent", api_url=API_URL, token_file=s.token)
    env = dict(s.env, LAAVAT_SIGNING_TOOL=str(FAKE_SIGNING_TOOL))
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    assert len(s.calls()) == 1


def test_signing_tool_config_env_overrides_config(signer, openssl, cnf):
    # LAAVAT_SIGNING_TOOL_CONFIG wins over the cnf signing-tool-config.
    s = signer("rsa2048")
    conf = cnf(signing_tool=FAKE_SIGNING_TOOL, signing_tool_config="/etc/x.ini")
    tail = ["imagesigning", "envelope", "signature", "-P", PRODUCT]
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf,
                env=dict(s.env, LAAVAT_SIGNING_TOOL_CONFIG="/etc/y.ini"), input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert call["argv"][:7] == ["-n", "/etc/y.ini"] + tail


def test_default_signing_tool_lookup_on_path(signer, openssl, cnf, tmp_path):
    # No signing-tool anywhere: the provider execs `signing-tool` from PATH.
    s = signer("rsa2048")
    conf = cnf(api_url=API_URL, token_file=s.token)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copy(FAKE_SIGNING_TOOL, bindir / "signing-tool")
    env = dict(s.env, PATH=str(bindir) + os.pathsep + os.environ["PATH"])
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert bytes.fromhex(call["data"]) == DATA_TO_SIGN


@pytest.mark.parametrize("value", ["0", "999999"])
@pytest.mark.parametrize("via_env", [True, False], ids=["env", "cnf"])
def test_timeout_boundaries_pass_through(value, via_env, signer, openssl, cnf):
    s = signer("rsa2048")
    if via_env:
        conf, env = s.cnf, dict(s.env, LAAVAT_SIGN_TIMEOUT=value)
    else:
        conf = cnf(signing_tool=FAKE_SIGNING_TOOL, api_url=API_URL, token_file=s.token,
                   wait_timeout=value)
        env = s.env
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert call["argv"][call["argv"].index("--wait-timeout") + 1] == value


@pytest.mark.parametrize("value", ["1000000", "10m"], ids=["7-digits", "10m"])
def test_timeout_boundaries_are_refused(value, signer, openssl, tmp_path):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf,
                env=dict(s.env, LAAVAT_SIGN_TIMEOUT=value), input=DATA_TO_SIGN)
    assert r.returncode == 1 and "invalid settings" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""
    assert tmpdir_is_empty(tmp_path)


def test_labels_timeout_and_approver(signer, openssl, cnf, tmp_path):
    s = signer("rsa2048")
    appr = tmp_path / "approver $HOME token"
    appr.write_text("appr-SECRET")
    conf = cnf(signing_tool=FAKE_SIGNING_TOOL, api_url=API_URL, token_file=s.token,
               approver_token_file=appr, wait_timeout="30")
    name, desc, md = "Release 1.2 – ü", "nightly $build", '{"build": 42, "-x": true}'
    env = dict(s.env, LAAVAT_SIGN_TIMEOUT="600", LAAVAT_SIGN_NAME=name, LAAVAT_SIGN_DESC=desc,
               LAAVAT_SIGN_METADATA=md)
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert strip_dirs(call["argv"]) == contract_argv(s, "SHA256") + [
        "--approver-token", "@" + str(appr), "--wait-timeout", "600", "-N", name, "-D", desc, "--metadata", md]
    assert "appr-SECRET" not in json.dumps(call) and TOKEN not in json.dumps(call)


@pytest.mark.parametrize("mode,text", [("fail", "exited with status 3"), ("signal", "killed by signal"),
                                       ("no-output", "wrote no signature"), ("garbage", "does not verify"),
                                       ("wrong-key", "does not verify")])
def test_failures_write_nothing(mode, text, signer, openssl, tmp_path):
    s = signer("rsa2048")
    out = tmp_path / "cert.der"
    r = openssl(["req", "-new", "-x509", "-key", s.ref, "-nodes", "-outform", "DER", "-out", out,
                 "-config", TI_CFG, "-sha256"], s.cnf, env=dict(s.env, FAKE_MODE=mode))
    assert r.returncode == 1 and text in r.stderr, r.stderr
    assert not out.exists() or out.stat().st_size == 0
    assert len(s.calls()) == 1
    assert_private_dir_used_and_removed(s, tmp_path)


def test_missing_signing_tool(signer, openssl, cnf, tmp_path):
    s = signer("rsa2048")
    conf = cnf(signing_tool="/nonexistent", api_url=API_URL, token_file=s.token)
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1 and "cannot run signing-tool" in r.stderr, r.stderr
    assert r.stdout_bytes == b"" and tmpdir_is_empty(tmp_path)


@pytest.mark.parametrize("unset", [True, False], ids=["unset", "empty"])
def test_tmpdir_falls_back_to_tmp(unset, signer, openssl):
    s = signer("rsa2048")
    env = dict(s.env)
    if unset:
        del env["TMPDIR"]
    else:
        env["TMPDIR"] = ""
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PKCS1v15(), SHA256())
    [call] = s.calls()
    tbs = call["argv"][call["argv"].index("-F") + 1]
    assert tbs.startswith("/tmp/laavat-provider-"), tbs
    assert call["dir_mode"] == 0o700 and call["tbs_mode"] == 0o600, call
    assert not os.path.exists(os.path.dirname(tbs))


def test_missing_tmpdir_is_a_clean_error(signer, openssl, tmp_path):
    s = signer("rsa2048")
    missing = tmp_path / "no-such-dir"
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=dict(s.env, TMPDIR=str(missing)),
                input=DATA_TO_SIGN)
    assert r.returncode == 1 and f"cannot create a directory in {missing}" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""
    assert tmpdir_is_empty(tmp_path)


def test_refuses_inside_signing_tool(signer, openssl):
    s = signer("rsa2048")
    env = dict(s.env, LAAVAT_PROVIDER_DEPTH="1")
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 1 and "refusing to sign inside signing-tool" in r.stderr, r.stderr
    assert s.calls() == []


def test_sha1_is_refused_without_a_request(signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha1", "-sign", s.ref], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    if libcrypto_version() >= (4, 0, 0):
        # OpenSSL 4.0 refuses sha1 at digest fetch, before the provider is
        # consulted, so the provider's own message never appears.
        assert "invalid digest" in r.stderr, r.stderr
    else:
        assert "is not supported; use SHA-256, SHA-384 or SHA-512" in r.stderr, r.stderr
    assert s.calls() == []


def test_pkcs1_padding_option_is_accepted(signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pkcs1"], s.cnf, env=s.env,
                input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PKCS1v15(), SHA256())
    assert len(s.calls()) == 1


def test_fake_signing_tool_is_executable():
    assert os.access(FAKE_SIGNING_TOOL, os.X_OK)


@pytest.mark.parametrize("sigopts", [[], ["-sigopt", "rsa_padding_mode:pss"]], ids=["pkcs1", "pss"])
def test_short_rsa_signature_is_refused(sigopts, signer, openssl, tmp_path):
    # RFC 8017: an RSA signature is exactly k bytes. A PSS signature with its leading zero byte
    # stripped still verifies, so the length is checked on its own.
    s = signer("rsa2048")
    out = tmp_path / "sig.bin"
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", out, *sigopts], s.cnf,
                env=dict(s.env, FAKE_MODE="short"), input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert "signing-tool wrote an RSA signature of 255 bytes; 256 expected" in r.stderr, r.stderr
    assert not out.exists() or out.stat().st_size == 0
    assert len(s.calls()) == 1
    assert_private_dir_used_and_removed(s, tmp_path)


@pytest.mark.parametrize("sig_mode,text", [
    ("oversized", "signing-tool wrote a signature of 1024 bytes; at most 72 expected"),
    ("empty", "signing-tool wrote no signature"),
    ("symlink", "cannot read the signature from signing-tool"),
])
def test_bad_signature_files_are_refused(sig_mode, text, signer, openssl, tmp_path):
    # ECDSA takes 1..max bytes, so an oversized signature file exercises the "at most" branch
    # (RSA has its own exact-length branch, covered by test_short_rsa_signature_is_refused).
    s = signer("p256")
    out = tmp_path / "sig.bin"
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", out], s.cnf,
                env=dict(s.env, LAAVAT_FAKE_SIG_MODE=sig_mode), input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert text in r.stderr, r.stderr
    assert not out.exists() or out.stat().st_size == 0
    assert len(s.calls()) == 1
    assert_private_dir_used_and_removed(s, tmp_path)


@pytest.mark.parametrize("which,kind", [("token", "missing"), ("token", "directory"), ("approver", "missing"),
                                       ("approver", "directory")])
def test_token_file_must_be_a_file(which, kind, signer, openssl, tmp_path):
    s = signer("rsa2048")
    if kind == "missing":
        value = "tok-PASTED-c2VjcmV0"  # a token pasted where its file belongs
    else:
        value = str(tmp_path / "tok-DIRECTORY-c2VjcmV0")
        os.mkdir(value)
    var = "LAAVAT_TOKEN_FILE" if which == "token" else "LAAVAT_APPROVER_TOKEN_FILE"
    name = "token-file" if which == "token" else "approver-token-file"
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf, env=dict(s.env, **{var: value}),
                input=DATA_TO_SIGN)
    assert r.returncode == 1 and f"{name} is not a readable file" in r.stderr, r.stderr
    assert "c2VjcmV0" not in r.stderr and "c2VjcmV0" not in r.stdout
    assert s.calls() == [] and r.stdout_bytes == b""
    assert tmpdir_is_empty(tmp_path)


def test_bogus_modules_dir_is_scrubbed_from_the_signer(signer, openssl, tmp_path):
    # OPENSSL_MODULES in the provider's own environment must not reach the
    # signer: the child inherits no module override, so a bogus directory
    # cannot break it, while sign+verify still succeeds.
    s = signer("rsa2048")
    data, sig, pub = tmp_path / "data.bin", tmp_path / "sig.bin", tmp_path / "pub.pem"
    data.write_bytes(DATA_TO_SIGN)
    env = dict(s.env, OPENSSL_MODULES="/nonexistent-modules-dir")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", sig, data], s.cnf, env=env)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert call["openssl_modules"] is None, call
    r = openssl(["pkey", "-in", s.ref, "-pubout", "-out", pub], s.cnf, env=env)
    assert r.returncode == 0, r.stderr
    r = openssl(["dgst", "-sha256", "-verify", pub, "-signature", sig, data], s.cnf, env=env)
    assert r.returncode == 0 and "Verified OK" in r.stdout, r.stdout + r.stderr
    assert len(s.calls()) == 1


def test_token_symlink_to_a_readable_file_works(signer, openssl, tmp_path):
    # Docker-secrets layouts mount the token as a symlink; the provider follows it.
    s = signer("rsa2048")
    link = tmp_path / "token-link"
    os.symlink(s.token, link)
    r = openssl(["dgst", "-sha256", "-sign", s.ref], s.cnf,
                env=dict(s.env, LAAVAT_TOKEN_FILE=str(link)), input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PKCS1v15(), SHA256())
    [call] = s.calls()
    assert "@" + str(link) in call["argv"]
    assert_private_dir_used_and_removed(s, tmp_path)


def test_signing_tool_stdin_is_dev_null(signer, openssl, tmp_path):
    s = signer("rsa2048")
    data = tmp_path / "data.bin"
    data.write_bytes(DATA_TO_SIGN)
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", tmp_path / "sig.bin", data], s.cnf, env=s.env,
                input=b"the host tool's own stdin")
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert call["stdin_is_devnull"] is True and call["stdin"] == "", call


def test_verify_with_the_public_key_extracted_from_the_reference(signer, openssl, tmp_path):
    # README Limits: verifying with the reference itself fails; its extracted public key works.
    s = signer("rsa2048")
    data, sig, pub = tmp_path / "data.bin", tmp_path / "sig.bin", tmp_path / "pub.pem"
    data.write_bytes(DATA_TO_SIGN)
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", sig, data], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    r = openssl(["dgst", "-sha256", "-verify", s.ref, "-signature", sig, data], s.cnf, env=s.env)
    assert r.returncode == 1, r.stdout + r.stderr
    r = openssl(["pkey", "-in", s.ref, "-pubout", "-out", pub], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    r = openssl(["dgst", "-sha256", "-verify", pub, "-signature", sig, data], s.cnf, env=s.env)
    assert r.returncode == 0 and "Verified OK" in r.stdout, r.stdout + r.stderr
    assert len(s.calls()) == 1


@pytest.mark.parametrize("depth", [20, 70], ids=["depth-20", "depth-70"])
def test_deeply_nested_state_dir_is_removed(depth, signer, openssl, tmp_path):
    s = signer("rsa2048")
    out = tmp_path / "sig.bin"
    env = dict(s.env, LAAVAT_FAKE_STATE_DEPTH=str(depth))
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", out], s.cnf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(out.read_bytes(), DATA_TO_SIGN, PKCS1v15(), SHA256())
    assert len(s.calls()) == 1
    assert_private_dir_used_and_removed(s, tmp_path)
