/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#ifndef LAAVAT_REMOTE_H
#define LAAVAT_REMOTE_H

#include <stddef.h>

struct lv_provctx;
struct lv_key;

/* Runs signing-tool once, following the provider <-> signing-tool contract, to sign tbs with
   key's LAAVAT key. hash is "SHA256", "SHA384" or "SHA512"; pss_saltlen < 0 means no PSS.
   1 and a signature (free with OPENSSL_free) of exactly EVP_PKEY_get_size(key->pub) bytes for
   RSA, 1..EVP_PKEY_get_size(key->pub) bytes for ECDSA, or 0 after lv_error(). The token files
   must be readable regular files. The signature is not otherwise checked here. */
int lv_remote_sign(const struct lv_provctx *pc, const struct lv_key *key, const char *hash,
                   int pss_saltlen, const unsigned char *tbs, size_t tbslen,
                   unsigned char **sig, size_t *siglen);

#endif
