/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#include "keyref.h"

#include <limits.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

/*
 * SEQUENCE { version INTEGER (1), productId UTF8String, operationId UTF8String,
 *            publicKey SubjectPublicKeyInfo }
 * publicKey is taken as ANY so that libcrypto does not decode the key in the
 * default library context; it is decoded below in ours, from the default
 * provider, and must be a SEQUENCE.
 */
typedef struct {
    ASN1_INTEGER *version;
    ASN1_UTF8STRING *product_id;
    ASN1_UTF8STRING *operation_id;
    ASN1_TYPE *public_key;
} LV_KEYREF;

ASN1_SEQUENCE(LV_KEYREF) = {
    ASN1_SIMPLE(LV_KEYREF, version, ASN1_INTEGER),
    ASN1_SIMPLE(LV_KEYREF, product_id, ASN1_UTF8STRING),
    ASN1_SIMPLE(LV_KEYREF, operation_id, ASN1_UTF8STRING),
    ASN1_SIMPLE(LV_KEYREF, public_key, ASN1_ANY),
} static_ASN1_SEQUENCE_END(LV_KEYREF)

/* Exact and locale-independent: 1-128 of [A-Za-z0-9._-], not starting with '-'. */
static int lv_copy_id(const ASN1_UTF8STRING *s, char out[LV_ID_MAX + 1])
{
    const unsigned char *d = ASN1_STRING_get0_data(s);
    int n = ASN1_STRING_length(s), i;

    if (d == NULL || n < 1 || n > LV_ID_MAX || d[0] == '-')
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = d[i];

        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    memcpy(out, d, (size_t)n);
    out[n] = '\0';
    return 1;
}

static const char *lv_check_key(EVP_PKEY *pub, int *type)
{
    static const char *const curves[] = { "prime256v1", "secp384r1", "secp521r1" };
    char group[64];
    size_t group_len = 0, i;
    int bits;

    if (EVP_PKEY_is_a(pub, "RSA")) {
        bits = EVP_PKEY_get_bits(pub);
        if (bits != 2048 && bits != 3072 && bits != 4096)
            return "the RSA key is not 2048, 3072 or 4096 bits";
        *type = EVP_PKEY_RSA;
        return NULL;
    }
    if (EVP_PKEY_is_a(pub, "EC")) {
        if (!EVP_PKEY_get_group_name(pub, group, sizeof(group), &group_len))
            return "the EC key is not on a named curve";
        for (i = 0; i < sizeof(curves) / sizeof(curves[0]); i++)
            if (strcmp(group, curves[i]) == 0) {
                *type = EVP_PKEY_EC;
                return NULL;
            }
        return "the EC key is not on P-256, P-384 or P-521";
    }
    return "publicKey is not an RSA or EC key";
}

/* OOM-visibility boundary: only explicit allocation-failure sites (an
   OPENSSL_* call returning NULL) report "out of memory"; an OOM inside the
   ASN.1/SPKI primitives below may still surface as a bad reference,
   because telling them apart needs error-queue archaeology whose
   staleness risk exceeds its value. */
static const char *lv_parse(OSSL_LIB_CTX *libctx, const unsigned char *der,
                            size_t len, struct lv_key *key)
{
    LV_KEYREF *ref = NULL;
    const unsigned char *p = der, *spki;
    unsigned char *enc = NULL;
    const char *why = NULL;
    int64_t version = 0;
    int spki_len, enc_len;

    if (der == NULL || len == 0 || len > LV_KEYREF_MAX_DER)
        return "not a DER key reference";
    ref = (LV_KEYREF *)ASN1_item_d2i(NULL, &p, (long)len, ASN1_ITEM_rptr(LV_KEYREF));
    if (ref == NULL) {
        why = "not a DER key reference";
        goto done;
    }
    if (p != der + len) {
        why = "trailing bytes after the key reference";
        goto done;
    }
    enc_len = ASN1_item_i2d((ASN1_VALUE *)ref, &enc, ASN1_ITEM_rptr(LV_KEYREF));
    if (enc_len < 0 || (size_t)enc_len != len || memcmp(enc, der, len) != 0) {
        why = "the key reference is not strict DER";
        goto done;
    }
    OPENSSL_free(enc);
    enc = NULL;

    if (!ASN1_INTEGER_get_int64(&version, ref->version) || version != 1) {
        why = "version is not 1";
        goto done;
    }
    if (!lv_copy_id(ref->product_id, key->product_id)) {
        why = "productId is not 1-128 characters of [A-Za-z0-9._-] not starting with '-'";
        goto done;
    }
    if (!lv_copy_id(ref->operation_id, key->operation_id)) {
        why = "operationId is not 1-128 characters of [A-Za-z0-9._-] not starting with '-'";
        goto done;
    }

    if (ref->public_key->type != V_ASN1_SEQUENCE) {
        why = "publicKey is not a SubjectPublicKeyInfo";
        goto done;
    }
    spki = ASN1_STRING_get0_data(ref->public_key->value.sequence);
    spki_len = ASN1_STRING_length(ref->public_key->value.sequence);
    p = spki;
    if (spki == NULL || spki_len <= 0
        || (key->pub = d2i_PUBKEY_ex(NULL, &p, spki_len, libctx, "provider=default")) == NULL
        || p != spki + spki_len) {
        why = "publicKey is not a SubjectPublicKeyInfo";
        goto done;
    }
    /* The key must re-encode to exactly the bytes we were given. */
    enc_len = i2d_PUBKEY(key->pub, &enc);
    if (enc_len != spki_len || memcmp(enc, spki, (size_t)spki_len) != 0) {
        why = "publicKey is not strict DER";
        goto done;
    }
    if ((why = lv_check_key(key->pub, &key->type)) != NULL)
        goto done;
    if ((key->spki = OPENSSL_memdup(spki, (size_t)spki_len)) == NULL) {
        why = "out of memory"; /* GCOV_EXCL_LINE: out of memory */
        goto done; /* GCOV_EXCL_LINE: out of memory */
    }
    key->spki_len = (size_t)spki_len;

done:
    OPENSSL_free(enc);
    ASN1_item_free((ASN1_VALUE *)ref, ASN1_ITEM_rptr(LV_KEYREF));
    return why;
}

struct lv_key *lv_key_from_der(OSSL_LIB_CTX *libctx, const unsigned char *der,
                               size_t len, const char **why)
{
    struct lv_key *key = OPENSSL_zalloc(sizeof(*key));
    const char *reason;

    if (key == NULL) {
        *why = "out of memory"; /* GCOV_EXCL_LINE: out of memory */
        return NULL; /* GCOV_EXCL_LINE: out of memory */
    }
    atomic_init(&key->refcnt, 1);
    /* Refusals are reported through *why; libcrypto's own errors stay out. */
    ERR_set_mark();
    reason = lv_parse(libctx, der, len, key);
    ERR_pop_to_mark();
    if (reason != NULL) {
        lv_key_free(key);
        *why = reason;
        return NULL;
    }
    return key;
}

void lv_key_up_ref(struct lv_key *key)
{
    atomic_fetch_add(&key->refcnt, 1);
}

void lv_key_free(struct lv_key *key)
{
    if (key == NULL)
        return;
    if (atomic_fetch_sub(&key->refcnt, 1) != 1)
        return;
    EVP_PKEY_free(key->pub);
    OPENSSL_free(key->spki);
    OPENSSL_free(key);
}
