/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
/*
 * Decoders for LAAVAT KEY REFERENCE files. The chain is
 *
 *   PEM "LAAVAT KEY REFERENCE"  --(DER, structure laavat-keyref)-->
 *   DER laavat-keyref           --(object reference)-->  keymgmt load()
 *
 * The PEM decoder is what OpenSSL's file store runs; the store hands its DER
 * to a key decoder chain, where the DER decoders turn it into a reference.
 */
#include "keyref.h"
#include "provider.h"

#include <string.h>

#include <openssl/bio.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>

#ifndef OSSL_OBJECT_PARAM_INPUT_TYPE /* OpenSSL 3.0 has no name for it; later ones read it */
#define OSSL_OBJECT_PARAM_INPUT_TYPE "input-type"
#endif

/* The decoder context is the provider context. */
static void *lv_dec_newctx(void *provctx)
{
    return provctx;
}

static void lv_dec_freectx(void *ctx)
{
    (void)ctx;
}

static int lv_dec_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return selection == 0 || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0;
}

static int lv_pem_decode(void *ctx, OSSL_CORE_BIO *cin, int selection,
                         OSSL_CALLBACK *object_cb, void *object_cbarg,
                         OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    const struct lv_provctx *pc = ctx;
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len = 0;
    const char *why = NULL;
    struct lv_key *key;
    OSSL_PARAM params[4];
    BIO *in;
    int ret = 1, got;

    (void)selection;
    (void)pw_cb;
    (void)pw_cbarg;
    if ((in = BIO_new_from_core_bio(pc->libctx, cin)) == NULL) {
        lv_error(pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: out of memory */
        return 0; /* GCOV_EXCL_LINE: out of memory */
    }
    ERR_set_mark();
    got = PEM_read_bio(in, &name, &header, &data, &len);
    ERR_pop_to_mark();
    /*
     * A PEM_read_bio failure is treated as no match without inspecting the
     * error queue: an out-of-memory inside PEM_read is indistinguishable
     * from bad input without queue archaeology whose staleness risk (an
     * unrelated queued error misreported as ours) exceeds its value.
     */
    if (got <= 0 || strcmp(name, LV_PEM_LABEL) != 0 || header[0] != '\0')
        goto done;

    if ((key = lv_key_from_der(pc->libctx, data, (size_t)len, &why)) == NULL) {
        /*
         * A decoder's errors survive only if it fails: libcrypto discards
         * them when it returns 1. Ours is the only decoder for this label,
         * so failing stops nothing else from decoding the file.
         */
        if (why != NULL && strcmp(why, "out of memory") == 0)
            lv_error(pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: out of memory */
        else
            lv_error(pc, LV_R_BAD_REFERENCE, "LAAVAT KEY REFERENCE: %s", why);
        ret = 0;
        goto done;
    }
    lv_key_free(key);
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_DATA, data, (size_t)len);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_STRUCTURE,
                                                 (char *)LV_KEYREF_STRUCTURE, 0);
    params[2] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_INPUT_TYPE, (char *)"der", 0);
    params[3] = OSSL_PARAM_construct_end();
    ret = object_cb(params, object_cbarg);

done:
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    BIO_free(in);
    return ret;
}

/* Read the whole input into a new buffer: 1 with *out set, 0 when it is empty
   or bigger than any valid reference (not one of ours), -1 after lv_error()
   when out of memory. */
static int lv_read_all(const struct lv_provctx *pc, OSSL_CORE_BIO *cin,
                       unsigned char **out, size_t *out_len)
{
    unsigned char *buf = OPENSSL_malloc(LV_KEYREF_MAX_DER + 1);
    size_t len = 0;
    BIO *in;
    int n;

    if (buf == NULL) {
        lv_error(pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: out of memory */
        return -1; /* GCOV_EXCL_LINE: out of memory */
    }
    if ((in = BIO_new_from_core_bio(pc->libctx, cin)) == NULL) {
        /* GCOV_EXCL_START: out of memory */
        OPENSSL_free(buf);
        lv_error(pc, LV_R_INTERNAL, "out of memory");
        return -1;
        /* GCOV_EXCL_STOP */
    }
    while (len <= LV_KEYREF_MAX_DER
           && (n = BIO_read(in, buf + len, (int)(LV_KEYREF_MAX_DER + 1 - len))) > 0)
        len += (size_t)n;
    BIO_free(in);
    if (len == 0 || len > LV_KEYREF_MAX_DER) {
        OPENSSL_free(buf);
        return 0;
    }
    *out = buf;
    *out_len = len;
    return 1;
}

static int lv_der_decode(const struct lv_provctx *pc, int type, const char *data_type,
                         OSSL_CORE_BIO *cin, int selection,
                         OSSL_CALLBACK *object_cb, void *object_cbarg)
{
    struct lv_key_ref ref = { LV_KEY_REF_MAGIC, NULL };
    int object_type = OSSL_OBJECT_PKEY, ret = 1, input;
    unsigned char *der = NULL;
    size_t len = 0;
    const char *why = NULL;
    OSSL_PARAM params[4];

    /* Defensive recheck: libcrypto consults does_selection before decode, so a
       non-keypair selection never reaches here (a params-only decode declined
       without covering this line). */
    if (!lv_dec_does_selection(NULL, selection))
        return 1; /* GCOV_EXCL_LINE */
    ERR_set_mark();
    input = lv_read_all(pc, cin, &der, &len);
    if (input < 0) {
        /* GCOV_EXCL_START: out of memory (lv_read_all failed) */
        ERR_pop_to_mark();
        lv_error(pc, LV_R_INTERNAL, "out of memory");
        ret = 0;
        goto done;
        /* GCOV_EXCL_STOP */
    }
    if (input)
        ref.key = lv_key_from_der(pc->libctx, der, len, &why);
    ERR_pop_to_mark();
    OPENSSL_free(der);
    /* An allocation failure is not a format mismatch: report it, don't decline.
       STORE may discard this diagnostic as upstream behavior: forcing this
       DER stage to fail with a marker error on the valid golden keyref via
       `openssl pkey -noout` (debian:stable, OpenSSL 3.5.7) surfaces only
       STORE's generic "unsupported" error, the marker swallowed. The raise
       stays regardless: our layer reports accurately and keeps the queue
       hygienic (raised after ERR_pop_to_mark); what STORE propagates is its
       own decision. */
    if (ref.key == NULL && why != NULL && strcmp(why, "out of memory") == 0) {
        /* GCOV_EXCL_START: out of memory */
        lv_error(pc, LV_R_INTERNAL, "out of memory");
        ret = 0;
        goto done;
        /* GCOV_EXCL_STOP */
    }
    if (ref.key == NULL || ref.key->type != type)
        goto done;
    ref.key->pc = pc;
    params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, (char *)data_type, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE, &ref, sizeof(ref));
    params[3] = OSSL_PARAM_construct_end();
    /* keymgmt load() takes its own reference; we always release ours below,
       however the constructor ran — even one that accepts without load(). */
    ret = object_cb(params, object_cbarg);

done:
    lv_key_free(ref.key);
    return ret;
}

static int lv_der_rsa_decode(void *ctx, OSSL_CORE_BIO *cin, int selection,
                             OSSL_CALLBACK *object_cb, void *object_cbarg,
                             OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    (void)pw_cb;
    (void)pw_cbarg;
    return lv_der_decode(ctx, EVP_PKEY_RSA, "RSA", cin, selection, object_cb, object_cbarg);
}

static int lv_der_ec_decode(void *ctx, OSSL_CORE_BIO *cin, int selection,
                            OSSL_CALLBACK *object_cb, void *object_cbarg,
                            OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    (void)pw_cb;
    (void)pw_cbarg;
    return lv_der_decode(ctx, EVP_PKEY_EC, "EC", cin, selection, object_cb, object_cbarg);
}

/*
 * libcrypto calls this when the keymgmt it picked for our reference is another
 * provider's. Handing that provider the public key would make a key that
 * cannot sign through LAAVAT, so refuse. Without this function libcrypto would
 * call a NULL pointer.
 *
 * Unreachable in practice: libcrypto prefers the decoder's own provider for
 * the keymgmt, and ours always ships both, so no mismatch can arise (no CLI
 * flow in 3.0-4.0 reaches it). The dispatch entry
 * itself is the fix.
 */
/* GCOV_EXCL_START: unreachable, see above */
static int lv_der_export_object(void *ctx, const void *objref, size_t objref_sz,
                                OSSL_CALLBACK *export_cb, void *export_cbarg)
{
    (void)objref;
    (void)objref_sz;
    (void)export_cb;
    (void)export_cbarg;
    lv_error((const struct lv_provctx *)ctx, LV_R_UNSUPPORTED_KEY,
             "LAAVAT KEY REFERENCE: needs the laavat key management");
    return 0;
}
/* GCOV_EXCL_STOP */

const OSSL_DISPATCH lv_pem_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))lv_dec_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))lv_dec_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (void (*)(void))lv_dec_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (void (*)(void))lv_pem_decode },
    { 0, NULL }
};

const OSSL_DISPATCH lv_der_rsa_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))lv_dec_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))lv_dec_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (void (*)(void))lv_dec_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (void (*)(void))lv_der_rsa_decode },
    { OSSL_FUNC_DECODER_EXPORT_OBJECT, (void (*)(void))lv_der_export_object },
    { 0, NULL }
};

const OSSL_DISPATCH lv_der_ec_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))lv_dec_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))lv_dec_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (void (*)(void))lv_dec_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (void (*)(void))lv_der_ec_decode },
    { OSSL_FUNC_DECODER_EXPORT_OBJECT, (void (*)(void))lv_der_export_object },
    { 0, NULL }
};
