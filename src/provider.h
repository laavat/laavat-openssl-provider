/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#ifndef LAAVAT_PROVIDER_H
#define LAAVAT_PROVIDER_H

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/types.h>

#include "settings.h"

/* Reason codes raised through lv_error(). */
enum {
    LV_R_BAD_REFERENCE = 1,
    LV_R_UNSUPPORTED_KEY,
    LV_R_PRIVATE_KEY_EXPORT,
    LV_R_SETTINGS,
    LV_R_SIGNING_TOOL,
    LV_R_BAD_SIGNATURE,
    LV_R_UNSUPPORTED,
    LV_R_INTERNAL
};

struct lv_provctx {
    const OSSL_CORE_HANDLE *handle;
    OSSL_LIB_CTX *libctx; /* child of the application's library context */

    /* Core error reporting functions, taken from the init dispatch table. */
    OSSL_FUNC_core_new_error_fn *core_new_error;
    OSSL_FUNC_core_set_error_debug_fn *core_set_error_debug;
    OSSL_FUNC_core_vset_error_fn *core_vset_error;

    struct lv_settings settings; /* from openssl.cnf, read once at init */
};

/* Signature dispatch tables (signature.c). */
extern const OSSL_DISPATCH lv_rsa_signature_functions[];
extern const OSSL_DISPATCH lv_ecdsa_signature_functions[];

void lv_error_at(const struct lv_provctx *pc, const char *file, int line,
                 const char *func, int reason, const char *fmt, ...)
    __attribute__((format(printf, 6, 7)));

/* fmt is mandatory: lv_error(pc, LV_R_INTERNAL, "message %d", n). */
#define lv_error(pc, reason, ...) \
    lv_error_at((pc), __FILE__, __LINE__, __func__, (reason), __VA_ARGS__)

#endif
