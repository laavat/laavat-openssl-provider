/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#include "provider.h"
#include "keyref.h"

#include <stdarg.h>
#include <stddef.h>

#include <openssl/crypto.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#ifndef LV_VERSION
#error "LV_VERSION must be defined by the build"
#endif

#define LV_NAME "LAAVAT Provider"

static const OSSL_ITEM lv_reason_strings[] = {
    { LV_R_BAD_REFERENCE, "bad key reference" },
    { LV_R_UNSUPPORTED_KEY, "unsupported key" },
    { LV_R_PRIVATE_KEY_EXPORT, "private key cannot be exported" },
    { LV_R_SETTINGS, "invalid settings" },
    { LV_R_SIGNING_TOOL, "signing-tool failed" },
    { LV_R_BAD_SIGNATURE, "bad signature" },
    { LV_R_UNSUPPORTED, "unsupported operation" },
    { LV_R_INTERNAL, "internal error" },
    { 0, NULL }
};

void lv_error_at(const struct lv_provctx *pc, const char *file, int line,
                 const char *func, int reason, const char *fmt, ...)
{
    va_list ap;

    /* Defensive: every caller passes a live provctx with all core functions. */
    if (pc == NULL || pc->core_new_error == NULL
        || pc->core_set_error_debug == NULL || pc->core_vset_error == NULL)
        return; /* GCOV_EXCL_LINE */
    pc->core_new_error(pc->handle);
    pc->core_set_error_debug(pc->handle, file, line, func);
    va_start(ap, fmt);
    pc->core_vset_error(pc->handle, (uint32_t)reason, fmt, ap);
    va_end(ap);
}

static const OSSL_PARAM lv_gettable[] = {
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *lv_gettable_params(void *provctx)
{
    (void)provctx;
    return lv_gettable;
}

/* The set arms below fail only on caller buffer mismatch; libcrypto always
   queries with fitting buffers, so they are unreachable. */
static int lv_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, LV_NAME))
        return 0; /* GCOV_EXCL_LINE */
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, LV_VERSION))
        return 0; /* GCOV_EXCL_LINE */
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, LV_VERSION))
        return 0; /* GCOV_EXCL_LINE */
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS)) != NULL
        && !OSSL_PARAM_set_int(p, 1))
        return 0; /* GCOV_EXCL_LINE */
    return 1;
}

static const OSSL_ALGORITHM lv_decoders[] = {
    { "DER", "provider=laavat,input=pem", lv_pem_decoder_functions, NULL },
    { "RSA:rsaEncryption", "provider=laavat,input=der,structure=" LV_KEYREF_STRUCTURE,
      lv_der_rsa_decoder_functions, NULL },
    { "EC:id-ecPublicKey", "provider=laavat,input=der,structure=" LV_KEYREF_STRUCTURE,
      lv_der_ec_decoder_functions, NULL },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM lv_keymgmt[] = {
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=laavat", lv_rsa_keymgmt_functions, NULL },
    { "EC:id-ecPublicKey:1.2.840.10045.2.1", "provider=laavat", lv_ec_keymgmt_functions, NULL },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM lv_signatures[] = {
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=laavat", lv_rsa_signature_functions, NULL },
    { "ECDSA", "provider=laavat", lv_ecdsa_signature_functions, NULL },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *lv_query_operation(void *provctx, int operation_id,
                                                int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    switch (operation_id) {
    case OSSL_OP_DECODER:
        return lv_decoders;
    case OSSL_OP_KEYMGMT:
        return lv_keymgmt;
    case OSSL_OP_SIGNATURE:
        return lv_signatures;
    default:
        return NULL;
    }
}

static const OSSL_ITEM *lv_get_reason_strings(void *provctx)
{
    (void)provctx;
    return lv_reason_strings;
}

static void lv_teardown(void *provctx)
{
    struct lv_provctx *pc = provctx;

    /* Defensive: libcrypto always passes the live provctx. */
    if (pc == NULL)
        return; /* GCOV_EXCL_LINE */
    OSSL_LIB_CTX_free(pc->libctx);
    lv_settings_free(&pc->settings);
    OPENSSL_free(pc);
}

static const OSSL_DISPATCH lv_dispatch[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))lv_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))lv_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))lv_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))lv_query_operation },
    { OSSL_FUNC_PROVIDER_GET_REASON_STRINGS, (void (*)(void))lv_get_reason_strings },
    { 0, NULL }
};

__attribute__((visibility("default")))
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provctx)
{
    struct lv_provctx *pc = OPENSSL_zalloc(sizeof(*pc));
    const OSSL_DISPATCH *core = in;
    OSSL_FUNC_core_get_params_fn *get_params = NULL;

    if (pc == NULL)
        return 0; /* GCOV_EXCL_LINE: out of memory */
    pc->handle = handle;
    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_NEW_ERROR:
            pc->core_new_error = OSSL_FUNC_core_new_error(in);
            break;
        case OSSL_FUNC_CORE_SET_ERROR_DEBUG:
            pc->core_set_error_debug = OSSL_FUNC_core_set_error_debug(in);
            break;
        case OSSL_FUNC_CORE_VSET_ERROR:
            pc->core_vset_error = OSSL_FUNC_core_vset_error(in);
            break;
        case OSSL_FUNC_CORE_GET_PARAMS:
            get_params = OSSL_FUNC_core_get_params(in);
            break;
        default:
            break;
        }
    }
    if (!lv_settings_load(&pc->settings, handle, get_params)) {
        OPENSSL_free(pc); /* GCOV_EXCL_LINE: out of memory (settings strdup) */
        return 0; /* GCOV_EXCL_LINE: out of memory (settings strdup) */
    }
    pc->libctx = OSSL_LIB_CTX_new_child(handle, core);
    if (pc->libctx == NULL) {
        /* GCOV_EXCL_START: out of memory */
        lv_settings_free(&pc->settings);
        OPENSSL_free(pc);
        return 0;
        /* GCOV_EXCL_STOP */
    }
    *provctx = pc;
    *out = lv_dispatch;
    return 1;
}
