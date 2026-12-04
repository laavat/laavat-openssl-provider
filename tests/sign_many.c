/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
/*
 * sign-many <ref.pem> <count> [pss]: makes count signatures with one key in one process, half with
 * one-shot EVP_DigestSign and half with three EVP_DigestSignUpdate calls and EVP_DigestSignFinal,
 * each preceded by a size query, and verifies every one with the public key copied into the
 * default provider. The key is loaded through OSSL_STORE, so OPENSSL_CONF decides the providers.
 * With "pss", both contexts get RSA-PSS with a 32-byte salt from one OSSL_PARAM array at init,
 * the salt length listed before the padding mode.
 * Exits 0 only if every signature verified; frees everything first, for valgrind.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/store.h>
#include <openssl/x509.h>

static EVP_PKEY *load_key(const char *path)
{
    OSSL_STORE_CTX *store = OSSL_STORE_open(path, NULL, NULL, NULL, NULL);
    OSSL_STORE_INFO *info;
    EVP_PKEY *pkey = NULL;

    if (store == NULL)
        return NULL;
    while (pkey == NULL && !OSSL_STORE_eof(store)) {
        if ((info = OSSL_STORE_load(store)) == NULL) {
            /* A persistent loader error never reaches EOF: fail fast
               instead of spinning on NULL forever. */
            if (OSSL_STORE_error(store))
                break;
            continue;
        }
        if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY)
            pkey = OSSL_STORE_INFO_get1_PKEY(info);
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(store);
    return pkey;
}

/* The public half of pkey as a default-provider key. */
static EVP_PKEY *default_pubkey(EVP_PKEY *pkey)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    EVP_PKEY *pub;
    int len = i2d_PUBKEY(pkey, &der);

    if (len <= 0)
        return NULL;
    p = der;
    pub = d2i_PUBKEY_ex(NULL, &p, len, NULL, "provider=default");
    OPENSSL_free(der);
    return pub;
}

/* One signature of data, split into three updates when split is set; 1 if it verified with pub. */
static int sign_one(EVP_PKEY *pkey, EVP_PKEY *pub, const unsigned char *data, size_t len, int split,
                    const OSSL_PARAM *params)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new(), *vctx = EVP_MD_CTX_new();
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int ok = 0;

    if (mctx == NULL || vctx == NULL || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, pkey, params) != 1)
        goto done;
    if (split) {
        if (EVP_DigestSignUpdate(mctx, data, len / 3) != 1
            || EVP_DigestSignUpdate(mctx, data + len / 3, len / 3) != 1
            || EVP_DigestSignUpdate(mctx, data + 2 * (len / 3), len - 2 * (len / 3)) != 1
            || EVP_DigestSignFinal(mctx, NULL, &siglen) != 1
            || (sig = OPENSSL_malloc(siglen)) == NULL
            || EVP_DigestSignFinal(mctx, sig, &siglen) != 1)
            goto done;
    } else if (EVP_DigestSign(mctx, NULL, &siglen, data, len) != 1
               || (sig = OPENSSL_malloc(siglen)) == NULL
               || EVP_DigestSign(mctx, sig, &siglen, data, len) != 1) {
        goto done;
    }
    ok = EVP_DigestVerifyInit_ex(vctx, NULL, "SHA256", NULL, "provider=default", pub, params) == 1
        && EVP_DigestVerify(vctx, sig, siglen, data, len) == 1;
done:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(vctx);
    EVP_MD_CTX_free(mctx);
    return ok;
}

int main(int argc, char **argv)
{
    EVP_PKEY *pkey = NULL, *pub = NULL;
    OSSL_PARAM pss[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, "32", 2),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, OSSL_PKEY_RSA_PAD_MODE_PSS,
                               sizeof(OSSL_PKEY_RSA_PAD_MODE_PSS) - 1),
        OSSL_PARAM_END
    };
    const OSSL_PARAM *params = NULL;
    unsigned char data[1000];
    char *end;
    long count, i;
    int ok = 0;

    if (argc < 3 || argc > 4 || (count = strtol(argv[2], &end, 10)) < 0 || *end != '\0' || argv[2][0] == '\0'
        || (argc == 4 && strcmp(argv[3], "pss") != 0)) {
        fprintf(stderr, "usage: sign-many <ref.pem> <count> [pss]\n");
        return 2;
    }
    if (argc == 4)
        params = pss;
    if ((pkey = load_key(argv[1])) == NULL || (pub = default_pubkey(pkey)) == NULL) {
        fprintf(stderr, "sign-many: cannot load %s\n", argv[1]);
        goto done;
    }
    for (i = 0; i < count; i++) {
        memset(data, 'a' + (int)(i % 26), sizeof(data));
        snprintf((char *)data, sizeof(data), "signature %ld of %ld", i, count);
        if (!sign_one(pkey, pub, data, sizeof(data), i >= count / 2, params)) {
            fprintf(stderr, "sign-many: signature %ld failed\n", i);
            goto done;
        }
    }
    ok = 1;
done:
    if (!ok)
        ERR_print_errors_fp(stderr);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(pkey);
    return ok ? 0 : 1;
}
