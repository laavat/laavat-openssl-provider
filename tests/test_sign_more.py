# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS, PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512
from cryptography.x509.oid import SignatureAlgorithmOID

from conftest import API_URL, DATA, KEYS, libcrypto_version, pem_of, spki
from make_keyref import armor, keyref_der

TI_CFG = DATA / "ti-cert.cfg"
DATA_TO_SIGN = b"firmware image\x00\x01\x02" * 100
HASHES = {"sha256": SHA256, "sha384": SHA384, "sha512": SHA512}

ECDSA_WITH_SHA256 = SignatureAlgorithmOID.ECDSA_WITH_SHA256
ECDSA_WITH_SHA384 = SignatureAlgorithmOID.ECDSA_WITH_SHA384
ECDSA_WITH_SHA512 = SignatureAlgorithmOID.ECDSA_WITH_SHA512

# `openssl req -subj` still wants a [req] section with a distinguished_name.
MINIMAL_REQ_CFG = "[req]\ndistinguished_name = dn\n[dn]\n"

FIT_ITS = """/dts-v1/;
/ {
    description = "laavat provider test";
    #address-cells = <1>;
    images {
        kernel {
            description = "kernel";
            data = /incbin/("kernel.bin");
            type = "kernel";
            arch = "arm64";
            os = "linux";
            compression = "none";
            load = <0x80080000>;
            entry = <0x80080000>;
            hash-1 {
                algo = "sha256";
            };
        };
    };
    configurations {
        default = "conf-1";
        conf-1 {
            description = "signed";
            kernel = "kernel";
            signature-1 {
                algo = "sha256,rsa4096";
                key-name-hint = "custMpk";
                sign-images = "kernel";
            };
        };
    };
};
"""


def sign_many():
    return os.environ["LAAVAT_SIGN_MANY"]


def probe():
    return os.environ["LAAVAT_PROBE"]


def minimal_req_cfg(tmp_path) -> Path:
    path = tmp_path / "req.cnf"
    path.write_text(MINIMAL_REQ_CFG)
    return path


def ti_req(s, out, *extra):
    return ["req", "-new", "-x509", "-key", s.ref, "-nodes", "-outform", "DER", "-out", out,
            "-config", TI_CFG, *extra]


def salt_length(argv):
    assert argv[argv.index("--padding") + 1] == "PSS"
    return int(argv[argv.index("--salt-length") + 1])


@pytest.mark.parametrize("saltopt,expected", [("digest", 64), ("max", 446), ("32", 32), (None, 64)])
def test_pss_salt_lengths(saltopt, expected, signer, openssl):
    s = signer("rsa4096")
    opts = ["-sigopt", "rsa_padding_mode:pss"]
    if saltopt is not None:
        opts += ["-sigopt", f"rsa_pss_saltlen:{saltopt}"]
    r = openssl(["dgst", "-sha512", "-sign", s.ref, *opts], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    assert call["argv"][-6:] == ["--hash", "SHA512", "--padding", "PSS", "--salt-length", str(expected)]
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PSS(MGF1(SHA512()), expected), SHA512())


@pytest.mark.parametrize("name,emlen", [("rsa2048", 256), ("rsa3072", 384), ("rsa4096", 512)])
@pytest.mark.parametrize("digest,hlen,hash_name,hash_cls",
                         [("sha256", 32, "SHA256", SHA256), ("sha384", 48, "SHA384", SHA384),
                          ("sha512", 64, "SHA512", SHA512)])
@pytest.mark.parametrize("saltopt", [None, "digest", "max", "32"])
def test_pss_salt_matrix(name, emlen, digest, hlen, hash_name, hash_cls, saltopt, signer, openssl):
    s = signer(name)
    opts = ["-sigopt", "rsa_padding_mode:pss"]
    if saltopt is not None:
        opts += ["-sigopt", f"rsa_pss_saltlen:{saltopt}"]
    r = openssl(["dgst", f"-{digest}", "-sign", s.ref, *opts], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    expected = {"digest": hlen, "max": emlen - hlen - 2, "32": 32, None: hlen}[saltopt]
    [call] = s.calls()
    assert call["argv"][-6:] == ["--hash", hash_name, "--padding", "PSS",
                                 "--salt-length", str(expected)]
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PSS(MGF1(hash_cls()), expected), hash_cls())


def test_pss_auto_and_auto_digestmax_salt_lengths(signer, openssl):
    s = signer("rsa2048")
    for opt, expected in [("auto", 256 - 32 - 2), ("-2", 256 - 32 - 2), ("-3", 256 - 32 - 2),
                          ("-1", 32), ("-4", 32)]:
        r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                     "-sigopt", f"rsa_pss_saltlen:{opt}"], s.cnf, env=s.env, input=DATA_TO_SIGN)
        assert r.returncode == 0, (opt, r.stderr)
        assert salt_length(s.calls()[-1]["argv"]) == expected, opt
        s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PSS(MGF1(SHA256()), expected), SHA256())


def test_pss_salt_too_long_is_refused(signer, openssl):
    s = signer("rsa4096")
    r = openssl(["dgst", "-sha512", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", "rsa_pss_saltlen:447"], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


@pytest.mark.parametrize("saltopt", [0, -5, 65536, "0", "abc", "-5"])
def test_pss_invalid_saltlens_are_refused(saltopt, signer, openssl, cnf):
    s = signer("rsa2048")
    # A broken signing-tool path proves the refusal happens before any request:
    # the salt error must win over the spawn error.
    conf = cnf(signing_tool="/nonexistent", api_url=API_URL, token_file=s.token)
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", f"rsa_pss_saltlen:{saltopt}"], conf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert f"PSS salt length {saltopt} is not valid" in r.stderr, r.stderr
    assert "cannot run signing-tool" not in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


@pytest.mark.parametrize("salt,readback", [(20, 20), (32, 32), (-1, 32)])
def test_pss_integer_saltlen_is_stored(salt, readback, signer):
    # The CLI only sends strings, so the OSSL_PARAM_INTEGER saltlen path needs
    # the C probe: pad mode PSS as INTEGER is the vehicle, salt as INTEGER.
    # 20 is not the SHA-256 default (32): the readback proves the value was
    # stored, not merely validated; -1 resolves to the digest length.
    s = signer("rsa2048")
    r = subprocess.run([probe(), "sigint-saltlen", str(salt), str(s.ref), str(s.cnf)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"salt-int={readback}" in r.stdout, r.stdout


@pytest.mark.parametrize("salt", [0, 65536, -5])
def test_pss_integer_saltlen_refusals_name_the_salt(salt, signer):
    s = signer("rsa2048")
    r = subprocess.run([probe(), "sigint-saltlen", str(salt), str(s.ref), str(s.cnf)],
                       capture_output=True, text=True)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"PSS salt length {salt} is not valid" in r.stderr, r.stderr


@pytest.mark.parametrize("saltopt", ["digest", "auto", "max", "auto-digestmax", "32"])
def test_pss_valid_saltnames_are_accepted(saltopt, signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", f"rsa_pss_saltlen:{saltopt}"], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    [call] = s.calls()
    salt = int(call["argv"][call["argv"].index("--salt-length") + 1])
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PSS(MGF1(SHA256()), salt), SHA256())


def test_pss_certificate(signer, openssl, tmp_path):
    s = signer("rsa2048")
    out = tmp_path / "cert.der"
    r = openssl(ti_req(s, out, "-sha256", "-sigopt", "rsa_padding_mode:pss",
                       "-sigopt", "rsa_pss_saltlen:digest"), s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    cert = x509.load_der_x509_certificate(out.read_bytes())
    assert cert.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS
    s.key.public_key().verify(cert.signature, cert.tbs_certificate_bytes, PSS(MGF1(SHA256()), 32), SHA256())
    [call] = s.calls()
    assert call["argv"][-6:] == ["--hash", "SHA256", "--padding", "PSS", "--salt-length", "32"]
    assert openssl(["verify", "-CAfile", pem_of(out), pem_of(out)], s.cnf, env=s.env).returncode == 0


def test_mgf1_mismatch_is_refused(signer, openssl):
    s = signer("rsa4096")
    r = openssl(["dgst", "-sha512", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", "rsa_mgf1_md:sha256"], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1 and "MGF1 digest must be the signature digest" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


@pytest.mark.parametrize("sigopt,text", [
    ("rsa_pss_saltlen:32", "PSS salt length can only be set after PSS padding"),
    ("rsa_mgf1_md:sha256", "MGF1 digest can only be set after PSS padding"),
])
def test_pss_options_without_pss_padding_are_refused(sigopt, text, signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", sigopt], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1 and text in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


def test_pss_options_after_switching_back_to_pkcs1_are_refused(signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", "rsa_padding_mode:pkcs1", "-sigopt", "rsa_pss_saltlen:32"],
                s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1 and "PSS salt length can only be set after PSS padding" in r.stderr, r.stderr
    assert s.calls() == []


def test_mgf1_equal_to_the_digest_is_accepted(signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha384", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", "rsa_mgf1_md:sha384"], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, PSS(MGF1(SHA384()), 48), SHA384())


@pytest.mark.parametrize("name,md,oid", [("p256", "sha256", ECDSA_WITH_SHA256), ("p384", "sha384", ECDSA_WITH_SHA384),
                                          ("p521", "sha512", ECDSA_WITH_SHA512)])
def test_ecdsa_certificates(name, md, oid, signer, openssl, tmp_path):
    s = signer(name)
    out = tmp_path / "cert.der"
    r = openssl(ti_req(s, out, "-" + md), s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    cert = x509.load_der_x509_certificate(out.read_bytes())
    assert cert.signature_algorithm_oid == oid
    s.key.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(HASHES[md]()))
    [call] = s.calls()
    assert call["argv"][-2:] == ["--hash", md.upper()] and "--padding" not in call["argv"]
    assert openssl(["verify", "-CAfile", pem_of(out), pem_of(out)], s.cnf, env=s.env).returncode == 0


def test_ecdsa_dgst_signature_is_der(signer, openssl):
    s = signer("p384")
    r = openssl(["dgst", "-sha384", "-sign", s.ref], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, DATA_TO_SIGN, ec.ECDSA(SHA384()))
    assert len(s.calls()) == 1


@pytest.mark.parametrize("sigopt", ["rsa_padding_mode:pss", "rsa_pss_saltlen:32", "rsa_mgf1_md:sha256"])
def test_ecdsa_refuses_pss(sigopt, signer, openssl):
    s = signer("p256")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", sigopt], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


def test_prehashed_signing_is_refused(signer, openssl, tmp_path):
    s = signer("rsa2048")
    digest = tmp_path / "digest"
    digest.write_bytes(bytes(32))
    r = openssl(["pkeyutl", "-sign", "-inkey", s.ref, "-in", digest, "-pkeyopt", "digest:sha256"],
                s.cnf, env=s.env)
    assert r.returncode == 1, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


def _dts_modulus(dts):
    m = re.search(r"rsa,modulus = <([^>]*)>;", dts)
    assert m, dts
    return int("".join(f"{int(w, 16):08x}" for w in m.group(1).split()), 16)


def test_mkimage_signs_a_fit(signer, openssl, tmp_path):
    s = signer("rsa4096")
    keys = tmp_path / "keys"
    keys.mkdir()
    shutil.copy(s.ref, keys / "custMpk.key")
    r = openssl(["req", "-new", "-x509", "-key", s.ref, "-subj", "/CN=custMpk", "-out", keys / "custMpk.crt",
                 "-config", minimal_req_cfg(tmp_path)], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    (tmp_path / "kernel.bin").write_bytes(os.urandom(4096))
    (tmp_path / "fit.its").write_text(FIT_ITS)
    (tmp_path / "pk.dts").write_text("/dts-v1/; / { };\n")
    # Room for the public key: when the -K dtb is full, mkimage grows it and signs again.
    subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-p", "4096", "-o", "pk.dtb", "pk.dts"], cwd=tmp_path, check=True)
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run(["mkimage", "-k", "keys", "-K", "pk.dtb", "-r", "-f", "fit.its", "fit.itb"],
                       cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    listing = subprocess.run(["dumpimage", "-l", "fit.itb"], cwd=tmp_path, capture_output=True, text=True,
                             check=True).stdout
    assert "sha256,rsa4096:custMpk" in listing, listing
    dts = subprocess.run(["dtc", "-I", "dtb", "-O", "dts", "pk.dtb"], cwd=tmp_path, capture_output=True,
                         text=True, check=True).stdout
    assert _dts_modulus(dts) == s.key.public_key().public_numbers().n
    _, second = s.calls()
    assert second["argv"][-2:] == ["--hash", "SHA256"] and "--padding" not in second["argv"]


def test_eight_parallel_certificates(signer, tmp_path):
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    outs = [tmp_path / f"cert{i}.der" for i in range(8)]
    procs = [subprocess.Popen(["openssl", *map(str, ti_req(s, out, "-sha256"))], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) for out in outs]
    results = [p.communicate() + (p.returncode,) for p in procs]
    for _, err, rc in results:
        assert rc == 0, err.decode(errors="replace")
    calls = s.calls()
    assert len(calls) == 8 and len({c["data_sha256"] for c in calls}) == 8
    for out in outs:
        cert = x509.load_der_x509_certificate(out.read_bytes())
        s.key.public_key().verify(cert.signature, cert.tbs_certificate_bytes, PKCS1v15(), SHA256())


def test_hundred_signatures_in_one_process(signer):
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([sign_many(), str(s.ref), "100"], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = s.calls()
    assert len(calls) == 100 and len({c["data_sha256"] for c in calls}) == 100


def test_pss_from_one_param_array_with_the_salt_first(signer):
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([sign_many(), str(s.ref), "4", "pss"], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = s.calls()
    assert len(calls) == 4 and all(salt_length(c["argv"]) == 32 for c in calls)


def test_sign_many_fails_when_a_signature_fails(signer):
    s = signer("p256")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf), FAKE_MODE="wrong-key")
    r = subprocess.run([sign_many(), str(s.ref), "2"], env=env, capture_output=True, text=True)
    assert r.returncode != 0 and r.returncode > 0, r.stdout + r.stderr
    assert len(s.calls()) == 1


def test_exactly_256_mib_signs_successfully(signer, openssl, tmp_path):
    # The cap boundary itself: exactly 256 MiB signs through the CLI and the
    # fake, and the signature verifies over all of it. Slow by design (~seconds).
    s = signer("rsa2048")
    data = bytes(256 << 20)
    big = tmp_path / "tbs.bin"
    big.write_bytes(data)
    r = openssl(["dgst", "-sha256", "-sign", s.ref, big], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(r.stdout_bytes, data, PKCS1v15(), SHA256())
    [call] = s.calls()
    assert call["data_sha256"] == hashlib.sha256(data).hexdigest()


VALGRIND = ["valgrind", "--error-exitcode=99", "--leak-check=full", "--errors-for-leak-kinds=definite", "-q"]

needs_valgrind = pytest.mark.skipif(not shutil.which("valgrind"), reason="no valgrind")
no_sanitizer = pytest.mark.skipif(os.environ.get("LAAVAT_SANITIZE"),
                                  reason="valgrind cannot run ASan-instrumented binaries")


def _vg(args, env):
    # Valgrind exits 99 on any error, so asserting the program's own exit code
    # also proves the run was valgrind-clean. Lossy text: dup-key's raw
    # signature on stdout is not decodable, but the needles are ASCII.
    return subprocess.run([*VALGRIND, *args], env=env, capture_output=True,
                          text=True, errors="replace")


@needs_valgrind
@no_sanitizer
def test_probe_subcommands_clean_under_valgrind(signer, tmp_path):
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    ref, cnf = str(s.ref), str(s.cnf)
    cases = [
        (["store-roundtrip", ref, cnf], 0, None),
        (["dup-key", ref, cnf], 0, None),
        (["dup-guard", ref, cnf], 0, None),
        (["der-cap", cnf], 0, "refused=1"),
        (["sigint-saltlen", "32", ref, cnf], 0, "salt-int=32"),
        (["sig-algid-smallbuf", ref, cnf], 1, "algid-smallbuf refused"),
        (["sigchld-echild", ref, cnf], 1, "ended while waiting"),
        (["dup-sigctx", ref], 0, None),
        (["small-sigbuf", ref], 1, "signature buffer"),
        (["sig-getparams", ref], 0, "post-key pad-int=6"),
        (["tbs-over-cap", ref], 1, "exceeds 256 MiB"),
        (["tbs-oneshot-over-cap", ref], 1, "exceeds 256 MiB"),
        (["sig-defaults", ref], 0, "salt-str=digest"),
        (["sigset-digest", "sha384", ref, cnf], 0, "digest=SHA2-384"),
        (["sigset-pad", "pss", ref, cnf], 0, "pad=pss"),
        (["key-eq", ref, ref, cnf], 0, "equal=1"),
        (["key-gettable", ref, cnf], 0, "gettable bits"),
    ]
    for argv, rc, needle in cases:
        r = _vg([probe(), *argv], env)
        assert r.returncode == rc, f"{argv}: {r.stdout + r.stderr}"
        if needle is not None:
            assert needle in r.stdout + r.stderr, f"{argv}: {r.stdout + r.stderr}"
    # dup-key, sigchld-echild and dup-sigctx (twice) are the only signers here.
    assert len(s.calls()) == 4
    assert not list((tmp_path / "t").iterdir())


@needs_valgrind
@no_sanitizer
@pytest.mark.parametrize("name", ["rsa2048", "rsa3072", "rsa4096", "p256", "p384", "p521"])
def test_sign_many_clean_under_valgrind(name, signer):
    # Four signs per type: two one-shot, two split across updates.
    s = signer(name)
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = _vg([sign_many(), str(s.ref), "4"], env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(s.calls()) == 4


@needs_valgrind
@no_sanitizer
def test_cert_flow_clean_under_valgrind(signer, tmp_path):
    s = signer("rsa4096")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    out = tmp_path / "cert.der"
    r = _vg(["openssl", *map(str, ti_req(s, out, "-sha512"))], env)
    assert r.returncode == 0, r.stderr
    cert = x509.load_der_x509_certificate(out.read_bytes())
    assert cert.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA512
    s.key.public_key().verify(cert.signature, cert.tbs_certificate_bytes, PKCS1v15(), SHA512())
    assert len(s.calls()) == 1


@needs_valgrind
@no_sanitizer
def test_pss_flow_clean_under_valgrind(signer):
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    # Binary capture: the signature on stdout is not text.
    proc = subprocess.run([*VALGRIND, "openssl", "dgst", "-sha256", "-sign", str(s.ref),
                           "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:max"],
                          env=env, input=DATA_TO_SIGN, capture_output=True)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    [call] = s.calls()
    salt = int(call["argv"][call["argv"].index("--salt-length") + 1])
    assert salt == 256 - 32 - 2
    s.key.public_key().verify(proc.stdout, DATA_TO_SIGN, PSS(MGF1(SHA256()), salt), SHA256())


@needs_valgrind
@no_sanitizer
def test_ecdsa_flow_clean_under_valgrind(signer):
    s = signer("p256")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    proc = subprocess.run([*VALGRIND, "openssl", "dgst", "-sha256", "-sign", str(s.ref)],
                          env=env, input=DATA_TO_SIGN, capture_output=True)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    s.key.public_key().verify(proc.stdout, DATA_TO_SIGN, ec.ECDSA(SHA256()))
    assert len(s.calls()) == 1


def test_cms_sign_with_certificate(signer, openssl, tmp_path):
    if libcrypto_version() < (3, 0, 13):
        pytest.skip("libcrypto < 3.0.13 runs X509_check_private_key here, which demands "
                    "private-key export; the provider never exports private material")
    s = signer("rsa2048")
    cert, data, sig = tmp_path / "cert.pem", tmp_path / "data", tmp_path / "sig.der"
    data.write_bytes(DATA_TO_SIGN)
    r = openssl(["req", "-new", "-x509", "-key", s.ref, "-subj", "/CN=signer", "-out", cert,
                 "-config", minimal_req_cfg(tmp_path)], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    r = openssl(["cms", "-sign", "-signer", cert, "-inkey", s.ref, "-in", data, "-binary",
                 "-outform", "DER", "-out", sig], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    r = openssl(["cms", "-verify", "-binary", "-noverify", "-inform", "DER", "-in", sig, "-content", data,
                 "-out", tmp_path / "verified"], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "verified").read_bytes() == DATA_TO_SIGN
    assert len(s.calls()) == 2


def test_x509_signs_a_csr_with_the_remote_key(signer, openssl, tmp_path):
    if libcrypto_version() < (3, 0, 13):
        pytest.skip("libcrypto < 3.0.13 runs X509_check_private_key here, which demands "
                    "private-key export; the provider never exports private material")
    s = signer("rsa3072")
    ordinary = tmp_path / "ordinary.pem"
    r = openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                 "-out", ordinary], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    ca, csr, leaf = tmp_path / "ca.pem", tmp_path / "leaf.csr", tmp_path / "leaf.pem"
    cfg = minimal_req_cfg(tmp_path)
    ca_cfg = tmp_path / "ca.cnf"
    ca_cfg.write_text("[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\n[dn]\n"
                      "[v3_ca]\nbasicConstraints = critical, CA:TRUE\n")
    r = openssl(["req", "-new", "-x509", "-key", s.ref, "-subj", "/CN=test-CA",
                 "-out", ca, "-config", ca_cfg], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    r = openssl(["req", "-new", "-key", ordinary, "-subj", "/CN=leaf",
                 "-out", csr, "-config", cfg], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    # Explicit empty extensions: OpenSSL 4.0 takes extensions from the config
    # default section (3.x defaulted to none), which would parse the provider
    # cnf as extensions; -clrext does not stop that (it only drops extensions
    # copied from the CSR). The empty section keeps 3.x behavior everywhere.
    noext = tmp_path / "noext.cnf"
    noext.write_text("[noext]\n")
    r = openssl(["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", s.ref, "-CAcreateserial",
                 "-days", "30", "-sha256", "-extfile", noext, "-extensions", "noext",
                 "-out", leaf], s.cnf, env=s.env)
    assert r.returncode == 0, r.stderr
    cert = x509.load_pem_x509_certificate(leaf.read_bytes())
    s.key.public_key().verify(cert.signature, cert.tbs_certificate_bytes, PKCS1v15(), SHA256())
    assert openssl(["verify", "-CAfile", ca, leaf], s.cnf, env=s.env).returncode == 0
    assert len(s.calls()) == 2


# --- Coverage drivers: one per otherwise reachable-but-uncovered
# provider line. Each pins a real refusal, default, or boundary, not a call count.


def test_sig_defaults_reports_pkcs1_and_digest(signer):
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([probe(), "sig-defaults", str(s.ref)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == "defaults pad-str=pkcs1 salt-str=digest mgf1=SHA2-256 digest=SHA2-256\n", r.stdout
    assert s.calls() == []


@pytest.mark.parametrize("name,value,rc,expect", [
    ("rsa2048", "sha384", 0, "digest=SHA2-384\n"),
    ("p256", "sha384", 0, "digest=SHA2-384\n"),
    ("rsa2048", "sha1", 1, "digest sha1 is not supported"),
])
def test_sigset_digest(name, value, rc, expect, cnf, ref_for):
    conf = cnf()
    r = subprocess.run([probe(), "sigset-digest", value, ref_for(name), conf],
                       capture_output=True, text=True)
    assert r.returncode == rc, r.stdout + r.stderr
    if rc == 0:
        assert r.stdout == expect, r.stdout
    else:
        assert expect in r.stderr, r.stderr


@pytest.mark.parametrize("name,value,rc,expect", [
    ("rsa2048", "pss", 0, "pad=pss\n"),
    ("rsa2048", "6", 0, "pad=pss\n"),
    ("rsa2048", "oaep", 1, "RSA padding mode oaep is not supported"),
    ("rsa2048", "7", 1, "RSA padding mode 7 is not supported"),
    ("p256", "pss", 1, "ECDSA takes no padding or PSS parameters"),
])
def test_sigset_pad(name, value, rc, expect, cnf, ref_for):
    conf = cnf()
    r = subprocess.run([probe(), "sigset-pad", value, ref_for(name), conf],
                       capture_output=True, text=True)
    assert r.returncode == rc, r.stdout + r.stderr
    if rc == 0:
        assert r.stdout == expect, r.stdout
    else:
        assert expect in r.stderr, r.stderr


@pytest.mark.parametrize("a,b,expected", [
    ("rsa2048", "rsa2048", 1),
    ("rsa2048", "rsa3072", 0),
    ("rsa2048", "p256", 0),
])
def test_key_eq_compares_spki_bytes(a, b, expected, cnf, ref_for):
    conf = cnf()
    ra, rb = ref_for(a), ref_for(a) if b == a else ref_for(b)
    r = subprocess.run([probe(), "key-eq", ra, rb, conf], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == f"equal={expected}\n", r.stdout


@pytest.mark.parametrize("name,expected", [
    ("rsa2048", "gettable bits security-bits max-size n e"),
    ("p256", "gettable bits security-bits max-size group pub encoded-pub-key"),
])
def test_key_gettable_lists_the_key_parameters(name, expected, cnf, ref_for):
    conf = cnf()
    r = subprocess.run([probe(), "key-gettable", ref_for(name), conf],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == expected + "\n", r.stdout


def test_tbs_oneshot_over_cap_is_refused_without_a_request(signer, tmp_path):
    # The one-shot cap, independent of the update cap: a single 257 MiB
    # EVP_DigestSign must fail before any request goes out.
    s = signer("rsa2048")
    env = dict(s.env, OPENSSL_CONF=str(s.cnf))
    r = subprocess.run([probe(), "tbs-oneshot-over-cap", str(s.ref)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "data to sign exceeds 256 MiB" in r.stderr, r.stderr
    assert s.calls() == []
    assert not list((tmp_path / "t").iterdir())


def test_mgf1_unknown_digest_is_refused(signer, openssl):
    s = signer("rsa2048")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", "rsa_mgf1_md:sha1"], s.cnf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert "digest sha1 is not supported" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


def test_pss_explicit_salt_past_the_key_max_is_unresolvable(signer):
    # 500 is inside the set-time range but past RSA-2048's max: the set
    # succeeds and the readback fails with the too-long error.
    s = signer("rsa2048")
    r = subprocess.run([probe(), "sigint-saltlen", "500", str(s.ref), str(s.cnf)],
                       capture_output=True, text=True)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "PSS salt length 500 is too long for the key; at most 222" in r.stderr, r.stderr


def test_huge_pem_payload_is_refused(cnf, openssl, tmp_path):
    path = tmp_path / "huge.pem"
    path.write_bytes(armor(os.urandom(17 * 1024)))
    assert openssl(["pkey", "-in", path, "-pubout"], cnf()).returncode == 1


def test_non_strict_spki_is_rejected(cnf, openssl, tmp_path):
    # Valid outer DER around an SPKI whose length is not minimal: d2i parses
    # it, but it does not re-encode to the same bytes.
    der = spki(KEYS["p256"])
    assert der[:2] == b"\x30\x59" and len(der) == 91
    path = tmp_path / "loose.pem"
    path.write_bytes(armor(keyref_der("prod-1", "op-1", b"\x30\x82\x00\x59" + der[2:])))
    r = openssl(["pkey", "-in", path, "-pubout"], cnf())
    assert r.returncode == 1, r.stderr
    assert "publicKey is not strict DER" in r.stderr, r.stderr


def test_non_sequence_public_key_is_rejected(cnf, openssl, tmp_path):
    path = tmp_path / "intkey.pem"
    path.write_bytes(armor(keyref_der("prod-1", "op-1", b"\x02\x01\x05")))
    r = openssl(["pkey", "-in", path, "-pubout"], cnf())
    assert r.returncode == 1, r.stderr
    assert "publicKey is not a SubjectPublicKeyInfo" in r.stderr, r.stderr


# An SPKI on a fully valid custom curve (y^2 = x^3 + x + 1 over F_23,
# base point (0, 1) of order 28, public key 3G = (3, 13)): d2i accepts it
# on 3.x, but it has no group name to resolve (4.0 rejects it one step
# earlier; the test pins both messages).
TINY_CURVE_SPKI = bytes.fromhex(
    "3037302f06072a8648ce3d02013024"
    "020101300c06072a8648ce3d0101020117"
    "3006040101040101040304000102011c020101"
    "03040004030d")


def test_unnamed_curve_ec_is_refused(cnf, openssl, tmp_path):
    path = tmp_path / "tiny.pem"
    path.write_bytes(armor(keyref_der("prod-1", "op-1", TINY_CURVE_SPKI)))
    r = openssl(["pkey", "-in", path, "-pubout"], cnf())
    assert r.returncode == 1, r.stderr
    if libcrypto_version() >= (4, 0, 0):
        # OpenSSL 4.0's d2i rejects the tiny explicit curve outright, before
        # the provider's own curve check is consulted.
        assert "publicKey is not a SubjectPublicKeyInfo" in r.stderr, r.stderr
    else:
        assert "the EC key is not on a named curve" in r.stderr, r.stderr


def test_explicit_p256_encoding_loads(cnf, openssl, tmp_path):
    # The same curve in explicit encoding still resolves to P-256 and loads.
    key, spki_der = tmp_path / "key.pem", tmp_path / "spki.der"
    subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1",
                    "-param_enc", "explicit", "-out", key], check=True)
    r = subprocess.run(["openssl", "ec", "-in", key, "-pubout", "-outform", "DER",
                        "-out", spki_der], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    der = spki_der.read_bytes()
    assert len(der) > 91  # named P-256 is 91 bytes; explicit is much bigger
    path = tmp_path / "explicit.pem"
    path.write_bytes(armor(keyref_der("prod-1", "op-1", der)))
    r = openssl(["pkey", "-in", path, "-pubout"], cnf())
    assert r.returncode == 0, r.stderr


def test_signature_path_holding_a_directory_is_refused(signer, openssl, cnf, tmp_path):
    # A signing-tool that leaves a directory where the signature belongs: the
    # read must refuse it as not-a-file, not follow it.
    s = signer("rsa2048")
    script = tmp_path / "mkdir-tool"
    script.write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do\n'
                      '    if [ "$1" = "-O" ]; then mkdir "$2"; fi\n'
                      '    shift\ndone\nexit 0\n')
    script.chmod(0o755)
    conf = cnf(signing_tool=str(script), api_url=API_URL, token_file=s.token)
    r = openssl(["dgst", "-sha256", "-sign", s.ref], conf, env=s.env, input=DATA_TO_SIGN)
    assert r.returncode == 1, r.stderr
    assert "signing-tool wrote no signature file" in r.stderr, r.stderr
    assert s.calls() == [] and r.stdout_bytes == b""


def test_state_dir_past_the_cleanup_ceiling_still_signs(signer, openssl, tmp_path):
    # 16 passes x 16 levels = 256: past that the private directory survives,
    # and the verified signature still succeeds (cleanup is best-effort).
    s = signer("rsa2048")
    out = tmp_path / "sig.bin"
    env = dict(s.env, LAAVAT_FAKE_STATE_DEPTH="300")
    r = openssl(["dgst", "-sha256", "-sign", s.ref, "-out", out], s.cnf, env=env, input=DATA_TO_SIGN)
    assert r.returncode == 0, r.stderr
    s.key.public_key().verify(out.read_bytes(), DATA_TO_SIGN, PKCS1v15(), SHA256())
    assert len(s.calls()) == 1
    leftovers = list((tmp_path / "t").iterdir())
    assert len(leftovers) == 1 and leftovers[0].name.startswith("laavat-provider-"), leftovers
