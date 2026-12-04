/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
/*
 * Key management for keys loaded from LAAVAT KEY REFERENCE files. A key holds
 * only the public half (in the default provider); the private key never
 * exists here, so nothing private can be exported.
 */
#include "keyref.h"
#include "provider.h"

#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

static void *lv_km_load(int type, const void *reference, size_t reference_sz)
{
    struct lv_key_ref ref;

    /* Defensive: libcrypto passes only the decoder's own 16-byte reference. */
    if (reference == NULL || reference_sz != sizeof(ref))
        return NULL; /* GCOV_EXCL_LINE */
    memcpy(&ref, reference, sizeof(ref));
    /* Defensive: the decoder always pairs its data type with the same keymgmt. */
    if (ref.magic != LV_KEY_REF_MAGIC || ref.key == NULL || ref.key->type != type)
        return NULL; /* GCOV_EXCL_LINE */
    /* Our own reference: the decoder keeps, and releases, its own. */
    lv_key_up_ref(ref.key);
    return ref.key;
}

static void *lv_rsa_load(const void *reference, size_t reference_sz)
{
    return lv_km_load(EVP_PKEY_RSA, reference, reference_sz);
}

static void *lv_ec_load(const void *reference, size_t reference_sz)
{
    return lv_km_load(EVP_PKEY_EC, reference, reference_sz);
}

static void lv_km_free(void *keydata)
{
    lv_key_free(keydata);
}

static void *lv_km_dup(const void *keydata_from, int selection)
{
    const struct lv_key *src = keydata_from;
    struct lv_key *dst;

    /* We hold only the public half plus the remote ids, so a params-only or
       private-only copy would still carry signing capability: refuse
       selections that cannot be represented instead of over-copying. */
    if (selection != 0 && (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return NULL;
    /* Defensive: libcrypto never dups a missing key (dup of an empty key
       short-circuits; copying from one dies inside libcrypto first). */
    if (src == NULL)
        return NULL; /* GCOV_EXCL_LINE */
    dst = OPENSSL_zalloc(sizeof(*dst));
    if (dst == NULL)
        return NULL; /* GCOV_EXCL_LINE: out of memory */
    atomic_init(&dst->refcnt, 1);
    memcpy(dst->product_id, src->product_id, sizeof(dst->product_id));
    memcpy(dst->operation_id, src->operation_id, sizeof(dst->operation_id));
    if (EVP_PKEY_up_ref(src->pub) != 1)
        goto err; /* GCOV_EXCL_LINE: a refcount bump cannot fail */
    dst->pub = src->pub;
    dst->type = src->type;
    dst->spki = OPENSSL_memdup(src->spki, src->spki_len);
    if (dst->spki == NULL)
        goto err; /* GCOV_EXCL_LINE: out of memory */
    dst->spki_len = src->spki_len;
    dst->pc = src->pc;
    return dst;

err: /* GCOV_EXCL_LINE: only via the excluded failures above */
    lv_key_free(dst); /* GCOV_EXCL_LINE: only via the excluded failures above */
    return NULL; /* GCOV_EXCL_LINE: only via the excluded failures above */
}

static int lv_km_has(const void *keydata, int selection)
{
    /*
     * The private key stays with the signing service, yet this must report
     * it present: the openssl CLI key loader refuses every keyref flow with
     * "Could not find private key" when has(PRIVATE_KEY) is 0 (probed
     * 2026-11-18: pkey/req/x509/dgst/cms all query 0x1 and fail; cms also
     * queries 0x2, mkimage 0x85), and libcrypto's own OSSL_STORE load path
     * returns NULL too. Private material stays protected at export instead
     * (lv_km_export refuses OSSL_KEYMGMT_SELECT_PRIVATE_KEY).
     */
    (void)selection;
    return keydata != NULL;
}

static int lv_km_match(const void *keydata1, const void *keydata2, int selection)
{
    const struct lv_key *a = keydata1, *b = keydata2;

    (void)selection;
    return a != NULL && b != NULL && a->spki_len == b->spki_len
        && memcmp(a->spki, b->spki, a->spki_len) == 0;
}

static int lv_km_get_params(void *keydata, OSSL_PARAM params[])
{
    struct lv_key *key = keydata;

    return key != NULL && EVP_PKEY_get_params(key->pub, params);
}

static const OSSL_PARAM lv_rsa_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM lv_ec_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *lv_rsa_gettable_params(void *provctx)
{
    (void)provctx;
    return lv_rsa_gettable;
}

static const OSSL_PARAM *lv_ec_gettable_params(void *provctx)
{
    (void)provctx;
    return lv_ec_gettable;
}

static int lv_km_export(void *keydata, int selection, OSSL_CALLBACK *param_cb, void *cbarg)
{
    struct lv_key *key = keydata;
    OSSL_PARAM *params = NULL;
    int ret;

    /* Defensive: libcrypto only exports loaded keys. */
    if (key == NULL)
        return 0; /* GCOV_EXCL_LINE */
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        lv_error(key->pc, LV_R_PRIVATE_KEY_EXPORT,
                 "the private key of LAAVAT key reference %s/%s stays with the signing service",
                 key->product_id, key->operation_id);
        return 0;
    }
    if (!EVP_PKEY_todata(key->pub, selection, &params))
        return 0; /* GCOV_EXCL_LINE: allocation failure only */
    ret = param_cb(params, cbarg);
    OSSL_PARAM_free(params);
    return ret;
}

static const OSSL_PARAM lv_rsa_export_table[] = {
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM lv_ec_export_table[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END
};

/* Unqueried: no libcrypto operation in 3.0-4.0 asks a loaded key for its
   export types (all enumeration goes through export/get_params directly).
   The tables stay for API completeness. */
/* GCOV_EXCL_START */
static const OSSL_PARAM *lv_rsa_export_types(int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 ? NULL : lv_rsa_export_table;
}
/* GCOV_EXCL_STOP */

/* Unqueried, like the RSA table above. */
/* GCOV_EXCL_START */
static const OSSL_PARAM *lv_ec_export_types(int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 ? NULL : lv_ec_export_table;
}
/* GCOV_EXCL_STOP */

static const char *lv_rsa_query_operation_name(int operation_id)
{
    return operation_id == OSSL_OP_SIGNATURE ? "RSA" : NULL;
}

static const char *lv_ec_query_operation_name(int operation_id)
{
    return operation_id == OSSL_OP_SIGNATURE ? "ECDSA" : NULL;
}

#define LV_KEYMGMT_FUNCTIONS(t)                                                          \
    const OSSL_DISPATCH lv_##t##_keymgmt_functions[] = {                                 \
        { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))lv_##t##_load },                       \
        { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))lv_km_free },                          \
        { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))lv_km_dup },                            \
        { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))lv_km_has },                            \
        { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))lv_km_match },                        \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))lv_km_get_params },              \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))lv_##t##_gettable_params }, \
        { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))lv_km_export },                      \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))lv_##t##_export_types },       \
        { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,                                        \
          (void (*)(void))lv_##t##_query_operation_name },                               \
        { 0, NULL }                                                                      \
    }

LV_KEYMGMT_FUNCTIONS(rsa);
LV_KEYMGMT_FUNCTIONS(ec);
