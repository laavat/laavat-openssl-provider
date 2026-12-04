# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
import json
import os
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from make_keyref import armor, keyref_der

DATA = Path(__file__).parent / "data"

# The inputs of signing-tool's keyref-golden.pem (copied to tests/data).
GOLDEN_PRODUCT = "11111111-2222-4333-8444-555555555555"
GOLDEN_OPER = "66666666-7777-4888-9999-000000000000"

# The ids in every reference the signing tests use.
PRODUCT = "0f6c2d0e-7b1a-4c55-9e0e-3a9d1c2b4f60"
OPER = "release_2026.11-a"

FAKE_SIGNING_TOOL = Path(__file__).parent / "fake_signing_tool.py"
API_URL = "https://laavat.invalid/api/v1"
TOKEN = "tok-SECRET"

_KEY_MAKERS = {
    "rsa1024": lambda: rsa.generate_private_key(65537, 1024),
    "rsa2048": lambda: rsa.generate_private_key(65537, 2048),
    "rsa3072": lambda: rsa.generate_private_key(65537, 3072),
    "rsa4096": lambda: rsa.generate_private_key(65537, 4096),
    "p224": lambda: ec.generate_private_key(ec.SECP224R1()),
    "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "p521": lambda: ec.generate_private_key(ec.SECP521R1()),
    "ed25519": ed25519.Ed25519PrivateKey.generate,
}


class _Keys(dict):
    """Private keys by name, each generated on first use and kept for the session.
    "<name>-other" is a second, different key of the same kind."""

    def __missing__(self, name):
        key = self[name] = _KEY_MAKERS[name.removesuffix("-other")]()
        return key


KEYS = _Keys()


def spki(priv) -> bytes:
    """DER SubjectPublicKeyInfo of a private (or public) key."""
    pub = priv.public_key() if hasattr(priv, "public_key") else priv
    return pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def spki_of_pem(text) -> bytes:
    return spki(serialization.load_pem_public_key(text.encode()))


def _with_pem_header(pem_bytes, header):
    first, rest = pem_bytes.split(b"\n", 1)
    return first + b"\n" + header + b"\n\n" + rest


def _bad_reference(case) -> bytes:
    good = keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(KEYS["p256"]))
    cases = {
        "wrong-label": lambda: armor(good, "LAAVAT KEY"),
        "pem-header": lambda: _with_pem_header(armor(good), b"Comment: hello"),
        "version-2": lambda: armor(keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(KEYS["p256"]), 2)),
        "empty-product": lambda: armor(keyref_der("", GOLDEN_OPER, spki(KEYS["p256"]))),
        "dash-product": lambda: armor(keyref_der("-abc", GOLDEN_OPER, spki(KEYS["p256"]))),
        "slash-operation": lambda: armor(keyref_der(GOLDEN_PRODUCT, "a/b", spki(KEYS["p256"]))),
        "long-operation": lambda: armor(keyref_der(GOLDEN_PRODUCT, "a" * 129, spki(KEYS["p256"]))),
        "trailing-bytes": lambda: armor(good + b"\x00"),
        "truncated": lambda: armor(good[:-1]),
        "rsa1024": lambda: armor(keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(KEYS["rsa1024"]))),
        "p224": lambda: armor(keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(KEYS["p224"]))),
        "ed25519": lambda: armor(keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(KEYS["ed25519"]))),
    }
    return cases[case]()


@pytest.fixture
def ref_for(tmp_path):
    """Return a callable writing a valid reference for KEYS[name]."""

    def make(name) -> Path:
        path = tmp_path / f"{name}.ref.pem"
        path.write_bytes(armor(keyref_der(GOLDEN_PRODUCT, GOLDEN_OPER, spki(KEYS[name]))))
        return path

    return make


@pytest.fixture
def bad_ref(tmp_path):
    """Return a callable writing one rejected reference per named case."""

    def make(case) -> Path:
        path = tmp_path / f"bad-{case}.ref.pem"
        path.write_bytes(_bad_reference(case))
        return path

    return make


@pytest.fixture(scope="session")
def module_path():
    return os.environ["LAAVAT_PROVIDER_MODULE"]


def _cnf_escape(value) -> str:
    """Escape a value for OpenSSL's config parser, which expands $var and
    interprets backslashes, quotes and comments."""
    return re.sub(r"""([\\$#"'])""", r"\\\1", str(value))


@pytest.fixture
def cnf(tmp_path, module_path):
    """Return a callable writing an openssl.cnf that activates default, then laavat."""

    def make(**settings) -> Path:
        lines = [
            "openssl_conf = openssl_init",
            "[openssl_init]",
            "providers = provider_sect",
            "[provider_sect]",
            "default = default_sect",
            "laavat = laavat_sect",
            "[default_sect]",
            "activate = 1",
            "[laavat_sect]",
            "activate = 1",
            f"module = {module_path}",
        ]
        for key, value in settings.items():
            lines.append(f"{key.replace('_', '-')} = {_cnf_escape(value)}")
        path = tmp_path / "openssl.cnf"
        path.write_text("\n".join(lines) + "\n")
        return path

    return make


def libcrypto_version() -> tuple:
    """Parse `openssl version` into (major, minor, patch).

    Gates tests on libcrypto behavior that changed between releases;
    each gate names the libcrypto limitation in its reason."""
    out = subprocess.run(["openssl", "version"], capture_output=True, text=True,
                         check=True).stdout
    m = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    assert m, f"cannot parse a libcrypto version from: {out!r}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


@pytest.fixture
def openssl():
    """Return a callable running the openssl CLI; a signal death fails the test."""

    def run(args, cnf, env=None, input=None):
        full_env = dict(os.environ if env is None else env)
        full_env["OPENSSL_CONF"] = str(cnf)
        r = subprocess.run(
            ["openssl", *args],
            env=full_env,
            input=input,
            capture_output=True,
        )
        r.stdout_bytes, r.stderr_bytes = r.stdout, r.stderr
        r.stdout = r.stdout.decode(errors="replace")
        r.stderr = r.stderr.decode(errors="replace")
        assert r.returncode >= 0, f"openssl killed by signal {-r.returncode}: {r.stderr}"
        return r

    return run


def strip_dirs(argv):
    """Replace the provider's private laavat-provider-XXXXXX directory in paths with <dir>."""
    return [re.sub(r"^.*/laavat-provider-[A-Za-z0-9]{6}(?=/)", "<dir>", a) for a in argv]


def pem_of(der_path) -> Path:
    """Write a PEM copy of a DER certificate next to it."""
    der_path = Path(der_path)
    cert = x509.load_der_x509_certificate(der_path.read_bytes())
    out = der_path.with_suffix(".pem")
    out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return out


def _private_pem(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


@pytest.fixture
def signer(tmp_path, cnf):
    """Return a callable setting up the fake signing-tool for KEYS[name]."""

    def make(name):
        tmp = tmp_path / "signer"
        tmp.mkdir()
        (tmp_path / "t").mkdir()
        ref = tmp / f"{name}.ref.pem"
        ref.write_bytes(armor(keyref_der(PRODUCT, OPER, spki(KEYS[name]))))
        key_pem, other_pem = tmp / "key.pem", tmp / "other.pem"
        key_pem.write_bytes(_private_pem(KEYS[name]))
        other_pem.write_bytes(_private_pem(KEYS[name + "-other"]))
        token = tmp / "token"
        token.write_text(TOKEN)
        log = tmp / "calls.jsonl"
        outside = tmp / "outside"
        outside.mkdir()
        (outside / "keep").write_text("keep")
        env = dict(os.environ)
        for var in list(env):
            if var.startswith("LAAVAT_") and var not in ("LAAVAT_PROVIDER_MODULE", "LAAVAT_TEST_BUILD_DIR"):
                del env[var]
        env.update(FAKE_KEY=str(key_pem), FAKE_OTHER_KEY=str(other_pem), FAKE_LOG=str(log),
                   FAKE_MODE="ok", FAKE_OUTSIDE=str(outside), TMPDIR=str(tmp_path / "t"))

        def calls():
            if not log.exists():
                return []
            return [json.loads(line) for line in log.read_text().splitlines()]

        return SimpleNamespace(
            key=KEYS[name], ref=ref, token=str(token), env=env, calls=calls, dir=tmp, outside=outside,
            cnf=cnf(signing_tool=FAKE_SIGNING_TOOL, api_url=API_URL, token_file=token))

    return make
