#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
"""A stand-in for signing-tool that accepts exactly the provider's argv contract:

  { -n CFG [-t @TOK] | -c -a URL -t @TOK } imagesigning envelope signature
    -P ID --operid ID -F <dir>/tbs.bin -O <dir>/signature.bin --state-dir <dir>/state
    --hash SHA256|SHA384|SHA512 [--padding PSS --salt-length N]
    [--approver-token @F] [--wait-timeout S] [-N name] [-D desc] [--metadata md]

Each call appends a JSON line to $FAKE_LOG (including the modes of the -F
file and its directory), fills --state-dir like the real tool would, with
nested directories and symlinks pointing at $FAKE_OUTSIDE (which the
provider's cleanup must not follow), prints a line to stdout and signs the -F
file with $FAKE_KEY. The log also records what is on stdin (whether it is
/dev/null and what can be read from it without blocking). $FAKE_MODE selects a
failure: fail, wrong-key, garbage (of an RSA key's length), no-output, signal or short (an RSA signature
one byte shorter than the modulus; with PSS, one that still verifies once the
leading zero byte is put back). LAAVAT_FAKE_SIG_MODE shapes the signature file
instead of its bytes: oversized (1024 bytes, past every key's maximum), empty
(a 0-byte file) or symlink (signature.bin as a symlink at a valid signature,
which the provider's O_NOFOLLOW read refuses); default ok. LAAVAT_FAKE_STATE_DEPTH
sets how many levels deep the nested directories go (default 2).
"""
import argparse
import hashlib
import json
import os
import select
import signal
import stat
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

COMMAND = ["imagesigning", "envelope", "signature"]
HASHES = {"SHA256": hashes.SHA256, "SHA384": hashes.SHA384, "SHA512": hashes.SHA512}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write(f"fake signing-tool: bad arguments: {message}\n")
        sys.exit(2)


def _at_file(value):
    if not value.startswith("@") or len(value) < 2:
        raise argparse.ArgumentTypeError("expected @<file>")
    return value


def parse(argv):
    if COMMAND[0] not in argv:
        _Parser().error("no imagesigning command")
    i = argv.index(COMMAND[0])
    head, cmd, tail = argv[:i], argv[i:i + 3], argv[i + 3:]
    if cmd != COMMAND:
        _Parser().error(f"expected {' '.join(COMMAND)}")

    g = _Parser(prog="signing-tool", allow_abbrev=False)
    g.add_argument("-n", dest="config")
    g.add_argument("-c", dest="cli", action="store_true")
    g.add_argument("-a", dest="api_url")
    g.add_argument("-t", dest="token", type=_at_file)
    ga = g.parse_args(head)
    if ga.config is not None:
        if ga.cli or ga.api_url is not None:
            g.error("-n excludes -c and -a")
    elif not (ga.cli and ga.api_url and ga.token):
        g.error("expected -n CFG [-t @TOK] or -c -a URL -t @TOK")
    expected = (["-n", ga.config] + (["-t", ga.token] if ga.token else []) if ga.config is not None
                else ["-c", "-a", ga.api_url, "-t", ga.token])
    if head != expected:
        g.error("global options out of order")

    s = _Parser(prog="signing-tool imagesigning envelope signature", allow_abbrev=False)
    s.add_argument("-P", dest="product", required=True)
    s.add_argument("--operid", required=True)
    s.add_argument("-F", dest="input", required=True)
    s.add_argument("-O", dest="output", required=True)
    s.add_argument("--state-dir", required=True)
    s.add_argument("--hash", required=True, choices=sorted(HASHES))
    s.add_argument("--padding", choices=["PSS"])
    s.add_argument("--salt-length", type=int)
    s.add_argument("--approver-token", type=_at_file)
    s.add_argument("--wait-timeout", type=int)
    s.add_argument("-N", dest="name")
    s.add_argument("-D", dest="desc")
    s.add_argument("--metadata")
    sa = s.parse_args(tail)
    if (sa.padding is None) != (sa.salt_length is None):
        s.error("--padding and --salt-length go together")
    return sa


def sign(key_path, data, args):
    key = serialization.load_pem_private_key(open(key_path, "rb").read(), None)
    h = HASHES[args.hash]()
    if isinstance(key, rsa.RSAPrivateKey):
        pad = (padding.PSS(padding.MGF1(h), args.salt_length) if args.padding == "PSS"
               else padding.PKCS1v15())
        return key.sign(data, pad, h)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(h))
    raise SystemExit("fake signing-tool: unsupported key")


def sign_short(key_path, data, args):
    """An RSA signature without its first byte. PSS is randomised, so sign until the first
    byte is zero: the stripped signature then still verifies with a lenient verifier."""
    for _ in range(100000):
        sig = sign(key_path, data, args)
        if sig[0] == 0 or args.padding != "PSS":
            return sig[1:]
    raise SystemExit("fake signing-tool: no PSS signature with a leading zero byte")


def stdin_state():
    """(stdin is /dev/null, what reading stdin returns without blocking, as text or None)."""
    try:
        st = os.fstat(0)
    except OSError:
        return False, None
    is_devnull = os.path.samestat(st, os.stat("/dev/null"))
    if not select.select([0], [], [], 0)[0]:
        return is_devnull, None
    return is_devnull, os.read(0, 4096).decode(errors="replace")


def fill_state_dir(state_dir):
    """Leave nested files and symlinks to the outside behind, as a cleanup trap."""
    depth = int(os.environ.get("LAAVAT_FAKE_STATE_DEPTH", "2"))
    levels = ["a", "b"] + [f"n{i}" for i in range(2, depth)]
    deep = os.path.join(state_dir, *levels)
    os.makedirs(deep)
    with open(os.path.join(deep, "file"), "w") as f:
        f.write("state\n")
    outside = os.environ.get("FAKE_OUTSIDE")
    if outside:
        os.symlink(outside, os.path.join(state_dir, "link"))
        os.symlink(outside, os.path.join(state_dir, "a", "link"))
        os.symlink(os.path.join(outside, "keep"), os.path.join(deep, "filelink"))


def main(argv):
    args = parse(argv)
    data = open(args.input, "rb").read()
    stdin_is_devnull, stdin_data = stdin_state()
    entry = {
        "argv": argv,
        "stdin_is_devnull": stdin_is_devnull,
        "stdin": stdin_data,
        "openssl_conf": os.environ.get("OPENSSL_CONF"),
        "openssl_modules": os.environ.get("OPENSSL_MODULES"),
        "depth": os.environ.get("LAAVAT_PROVIDER_DEPTH"),
        "data_sha256": hashlib.sha256(data).hexdigest(),
        "tbs_mode": stat.S_IMODE(os.lstat(args.input).st_mode),
        "dir_mode": stat.S_IMODE(os.lstat(os.path.dirname(args.input)).st_mode),
    }
    if len(data) <= 64 * 1024:
        entry["data"] = data.hex()
    with open(os.environ["FAKE_LOG"], "a") as log:
        log.write(json.dumps(entry) + "\n")

    fill_state_dir(args.state_dir)
    print(f"fake signing-tool: signing {len(data)} bytes for {args.product}/{args.operid}", flush=True)
    mode = os.environ.get("FAKE_MODE", "ok")
    if mode == "fail":
        sys.stderr.write("fake signing-tool: the signing service refused the request\n")
        return 3
    if mode == "signal":
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == "no-output":
        return 0
    if mode == "garbage":
        # The right length for an RSA key (so that only the check against the key can refuse it).
        key = serialization.load_pem_private_key(open(os.environ["FAKE_KEY"], "rb").read(), None)
        sig = b"\x01" * (key.key_size // 8 if isinstance(key, rsa.RSAPrivateKey) else 10)
    elif mode == "wrong-key":
        sig = sign(os.environ["FAKE_OTHER_KEY"], data, args)
    elif mode == "short":
        sig = sign_short(os.environ["FAKE_KEY"], data, args)
    elif mode == "ok":
        sig = sign(os.environ["FAKE_KEY"], data, args)
    else:
        raise SystemExit(f"fake signing-tool: unknown FAKE_MODE {mode}")
    sig_mode = os.environ.get("LAAVAT_FAKE_SIG_MODE", "ok")
    if sig_mode == "oversized":
        sig = b"\x01" * 1024
    elif sig_mode == "empty":
        sig = b""
    elif sig_mode == "symlink":
        # A valid signature behind a link: the refusal must be about the link, not the bytes.
        real = args.output + ".real"
        with open(real, "wb") as out:
            out.write(sig)
        os.symlink(real, args.output)
        return 0
    elif sig_mode != "ok":
        raise SystemExit(f"fake signing-tool: unknown LAAVAT_FAKE_SIG_MODE {sig_mode}")
    with open(args.output, "wb") as out:
        out.write(sig)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
