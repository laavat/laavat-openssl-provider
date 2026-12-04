# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
"""Build LAAVAT KEY REFERENCE files for tests, independently of signing-tool.

    SEQUENCE { version INTEGER, productId UTF8String, operationId UTF8String,
               publicKey SubjectPublicKeyInfo }
"""
from asn1crypto import core, pem


class _KeyRef(core.Sequence):
    # publicKey is kept as raw DER so tests can embed any SubjectPublicKeyInfo.
    _fields = [
        ("version", core.Integer),
        ("productId", core.UTF8String),
        ("operationId", core.UTF8String),
        ("publicKey", core.Any),
    ]


def keyref_der(product_id, operation_id, spki_der, version=1) -> bytes:
    return _KeyRef({
        "version": version,
        "productId": product_id,
        "operationId": operation_id,
        "publicKey": core.Any.load(spki_der),
    }).dump()


def armor(der, label="LAAVAT KEY REFERENCE") -> bytes:
    return pem.armor(label, der)
