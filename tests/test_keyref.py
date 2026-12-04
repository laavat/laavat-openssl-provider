# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
import os
import random
import subprocess

import pytest
from asn1crypto import pem
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA256

from conftest import DATA, GOLDEN_OPER, GOLDEN_PRODUCT, KEYS, OPER, PRODUCT, spki, spki_of_pem
from make_keyref import armor, keyref_der

# The message probe dup-key signs; mirrored from tests/probe.c (dup_msg).
DUP_KEY_MESSAGE = b"dup-key signs with the duplicate"


def probe():
    return os.environ["LAAVAT_PROBE"]


def test_generator_matches_the_signing_tool_golden():
    golden = (DATA / "keyref-golden.pem").read_bytes()
    assert armor(keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(ec.derive_private_key(1, ec.SECP256R1())))) == golden


def test_golden_reference_loads(cnf, openssl):
    r = openssl(["pkey", "-in", DATA / "keyref-golden.pem", "-pubout"], cnf())
    assert r.returncode == 0, r.stderr
    assert spki_of_pem(r.stdout) == spki(ec.derive_private_key(1, ec.SECP256R1()))


def test_store_roundtrip_loads_the_golden_reference(cnf):
    conf = cnf()
    r = subprocess.run([probe(), "store-roundtrip", DATA / "keyref-golden.pem", conf],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("name", ["rsa2048", "p256"])
def test_dup_key_signs_with_the_remote_ids(name, signer):
    s = signer(name)
    r = subprocess.run([probe(), "dup-key", str(s.ref), str(s.cnf)], env=s.env, capture_output=True)
    assert r.returncode == 0, r.stderr.decode(errors="replace")
    [call] = s.calls()
    argv = call["argv"]
    assert argv[argv.index("-P") + 1] == PRODUCT
    assert argv[argv.index("--operid") + 1] == OPER
    if name.startswith("rsa"):
        s.key.public_key().verify(r.stdout, DUP_KEY_MESSAGE, PKCS1v15(), SHA256())
    else:
        s.key.public_key().verify(r.stdout, DUP_KEY_MESSAGE, ec.ECDSA(SHA256()))


@pytest.mark.parametrize("name", ["rsa2048", "p256"])
def test_params_only_copy_onto_an_empty_key_is_refused(name, cnf, ref_for):
    conf = cnf()
    r = subprocess.run([probe(), "dup-guard", ref_for(name), conf],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("name", ["rsa2048", "rsa3072", "rsa4096", "p256", "p384", "p521"])
def test_pubout_is_the_embedded_key(name, cnf, openssl, ref_for):
    r = openssl(["pkey", "-in", ref_for(name), "-pubout"], cnf())
    assert r.returncode == 0 and spki_of_pem(r.stdout) == spki(KEYS[name]), r.stderr


def test_private_key_never_leaves(cnf, openssl, ref_for):
    r = openssl(["pkey", "-in", ref_for("rsa2048")], cnf())
    assert r.returncode == 1 and b"PRIVATE KEY" not in r.stdout.encode()


@pytest.mark.parametrize("case", ["wrong-label", "pem-header", "version-2", "empty-product", "dash-product",
                                  "slash-operation", "long-operation", "trailing-bytes", "truncated",
                                  "rsa1024", "p224", "ed25519"])
def test_rejected_references(case, cnf, openssl, bad_ref):
    assert openssl(["pkey", "-in", bad_ref(case), "-pubout"], cnf()).returncode == 1


def test_a_rejection_names_its_reason(cnf, openssl, bad_ref):
    r = openssl(["pkey", "-in", bad_ref("dash-product"), "-pubout"], cnf())
    assert "LAAVAT KEY REFERENCE" in r.stderr and "productId" in r.stderr


@pytest.mark.parametrize("size", [16384, 16385], ids=["at-cap", "over-cap"])
def test_huge_garbage_is_refused_cleanly(size, cnf, openssl, tmp_path):
    path = tmp_path / "huge.bin"
    path.write_bytes((bytes(range(256)) * 65)[:size])
    assert openssl(["pkey", "-in", path, "-pubout"], cnf()).returncode == 1


def test_der_decoder_stops_at_the_cap(cnf):
    conf = cnf()
    r = subprocess.run([probe(), "der-cap", conf], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("product, operation", [
    ("a" * 128, "Z" * 128),
    ("a.b_c-D9", "0"),
    ("_", ".-"),
])
def test_boundary_ids_are_accepted(product, operation, cnf, openssl, tmp_path):
    path = tmp_path / "ref.pem"
    path.write_bytes(armor(keyref_der(product, operation, spki(KEYS["p256"]))))
    r = openssl(["pkey", "-in", path, "-pubout"], cnf())
    assert r.returncode == 0 and spki_of_pem(r.stdout) == spki(KEYS["p256"]), r.stderr


def test_non_strict_der_is_rejected(cnf, openssl, tmp_path):
    # The golden reference with its outer SEQUENCE length in a non-minimal long form (82 00 aa).
    der = pem.unarmor((DATA / "keyref-golden.pem").read_bytes())[2]
    assert der[:3] == b"\x30\x81\xaa"
    path = tmp_path / "ber.pem"
    path.write_bytes(armor(b"\x30\x82\x00\xaa" + der[3:]))
    assert openssl(["pkey", "-in", path, "-pubout"], cnf()).returncode == 1


def _mutate(rng, der):
    op = rng.randrange(4)
    if op == 0:
        i = rng.randrange(len(der))
        return der[:i] + bytes([der[i] ^ rng.randrange(1, 256)]) + der[i + 1:]
    if op == 1:
        i = rng.randrange(len(der) + 1)
        return der[:i] + bytes([rng.randrange(256)]) + der[i:]
    if op == 2:
        i = rng.randrange(len(der))
        return der[:i] + der[i + 1:]
    return der[:rng.randrange(len(der))]


def test_mutations_never_crash(cnf, openssl, tmp_path):
    der = pem.unarmor((DATA / "keyref-golden.pem").read_bytes())[2]
    rng = random.Random(1)
    conf = cnf()
    path = tmp_path / "mutant.pem"
    for n in range(500):
        mutant = _mutate(rng, der)
        path.write_bytes(armor(mutant))
        r = openssl(["pkey", "-in", path, "-noout"], conf)
        assert r.returncode in (0, 1), f"mutation {n} ({mutant.hex()}): {r.stderr}"
        if r.returncode == 0:
            # A mutant that loads must yield a usable public key, not a corrupt half-object.
            r = openssl(["pkey", "-in", path, "-pubout"], conf)
            assert r.returncode == 0, f"mutation {n} ({mutant.hex()}): {r.stderr}"


def test_ordinary_keys_unaffected(cnf, openssl, tmp_path):
    conf = cnf()
    rsa_key, ec_key = tmp_path / "rsa.pem", tmp_path / "ec.pem"
    pub, data, sig = tmp_path / "rsa.pub.pem", tmp_path / "data.bin", tmp_path / "data.sig"
    data.write_bytes(b"ordinary keys still work\n")
    steps = [
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsa_key],
        ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", ec_key],
        ["pkey", "-in", rsa_key, "-pubout", "-out", pub],
        ["dgst", "-sha256", "-sign", rsa_key, "-out", sig, data],
        ["dgst", "-sha256", "-verify", pub, "-signature", sig, data],
        ["dgst", "-sha256", "-sign", ec_key, "-out", sig, data],
    ]
    for args in steps:
        r = openssl(args, conf)
        assert r.returncode == 0, f"{args}: {r.stderr}"
