/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
/*
 * Signatures with LAAVAT keys. The data to sign is buffered and handed to
 * signing-tool in one request when the signature is asked for; the result is
 * checked against the public key in the reference before it is returned.
 *
 * Everything that is the same for every key type is here once; a struct
 * lv_sigalg holds what differs (padding and PSS for RSA, none for ECDSA).
 */
#include "keyref.h"
#include "provider.h"
#include "remote.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#define LV_TBS_MAX ((size_t)256 << 20)

/* PSS salt lengths by rule, as libcrypto numbers them (RSA_PSS_SALTLEN_*; the last is 3.1+). */
#define LV_SALTLEN_DIGEST (-1)
#define LV_SALTLEN_AUTO (-2)
#define LV_SALTLEN_MAX (-3)
#define LV_SALTLEN_AUTO_DIGESTMAX (-4)

struct lv_sigctx;

struct lv_sigalg {
    int key_type;           /* EVP_PKEY_RSA or EVP_PKEY_EC */
    int default_pad_mode;   /* the pad_mode a fresh context gets */
    const OSSL_PARAM *gettable, *settable;
    /* Gives a default-provider verify context the same scheme parameters as ctx. */
    int (*setup_verify)(const struct lv_sigctx *ctx, EVP_PKEY_CTX *vctx);
    /* The --salt-length for signing-tool, -1 for no PSS, or -2 after lv_error(). */
    int (*pss_saltlen)(const struct lv_sigctx *ctx);
    /* The type's own parameters; the shared ones are handled before these are called. */
    int (*get_params)(struct lv_sigctx *ctx, OSSL_PARAM params[]);
    int (*set_params)(struct lv_sigctx *ctx, const OSSL_PARAM params[]);
};

struct lv_sigctx {
    const struct lv_provctx *pc;
    const struct lv_sigalg *alg;
    const struct lv_key *key; /* borrowed: the caller's EVP_PKEY keeps it alive */
    const char *mdname;       /* the digest, as libcrypto names it */
    const char *hash;         /* the digest, as signing-tool names it */
    int hlen;                 /* the digest's size in bytes */
    int pad_mode;             /* RSA_PKCS1_PADDING or RSA_PKCS1_PSS_PADDING (RSA) */
    int saltlen;              /* PSS salt length as asked for: >= 0 or one of LV_SALTLEN_* */
    const char *mgf1;         /* the MGF1 digest asked for (an mdname), or NULL */
    unsigned char *buf;       /* the data to sign so far */
    size_t len, cap;
};

static const struct { const char *mdname, *hash; int hlen; } lv_digests[] = {
    { "SHA2-256", "SHA256", 32 }, /* the default */
    { "SHA2-384", "SHA384", 48 },
    { "SHA2-512", "SHA512", 64 },
};

/* The lv_digests index of a digest by any of its names, or -1 after lv_error(). */
static int lv_find_digest(const struct lv_sigctx *ctx, const char *name)
{
    EVP_MD *md;
    size_t i;

    ERR_set_mark();
    md = EVP_MD_fetch(ctx->pc->libctx, name, "provider=default");
    ERR_pop_to_mark();
    for (i = 0; md != NULL && i < sizeof(lv_digests) / sizeof(lv_digests[0]); i++)
        if (EVP_MD_is_a(md, lv_digests[i].mdname)) {
            EVP_MD_free(md);
            return (int)i;
        }
    EVP_MD_free(md);
    lv_error(ctx->pc, LV_R_UNSUPPORTED, "digest %s is not supported; use SHA-256, SHA-384 or SHA-512", name);
    return -1;
}

/* name may be any of the digest's names; NULL or "" means SHA-256. */
static int lv_set_digest(struct lv_sigctx *ctx, const char *name)
{
    int i = name == NULL || name[0] == '\0' ? 0 : lv_find_digest(ctx, name);

    if (i < 0)
        return 0;
    ctx->mdname = lv_digests[i].mdname;
    ctx->hash = lv_digests[i].hash;
    ctx->hlen = lv_digests[i].hlen;
    return 1;
}

/* A verify context on the reference's public key in the default provider, set up like ctx. */
static EVP_MD_CTX *lv_verify_ctx(const struct lv_sigctx *ctx, EVP_PKEY_CTX **vpctx)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();

    *vpctx = NULL;
    /* Out of memory, or RSA setup failing: the salt recomputation cannot fail
       here (it succeeded in pss_saltlen just before, on the same key), so only
       allocation failure reaches this. */
    if (mctx == NULL
        || EVP_DigestVerifyInit_ex(mctx, vpctx, ctx->mdname, ctx->pc->libctx, "provider=default",
                                   ctx->key->pub, NULL) != 1
        || !ctx->alg->setup_verify(ctx, *vpctx)) {
        EVP_MD_CTX_free(mctx); /* GCOV_EXCL_LINE */
        return NULL; /* GCOV_EXCL_LINE */
    }
    return mctx;
}

static void *lv_sig_newctx(void *provctx, const struct lv_sigalg *alg)
{
    struct lv_sigctx *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL; /* GCOV_EXCL_LINE: out of memory */
    ctx->pc = provctx;
    ctx->alg = alg;
    ctx->pad_mode = alg->default_pad_mode;
    ctx->saltlen = LV_SALTLEN_DIGEST;
    ctx->mdname = lv_digests[0].mdname;
    ctx->hash = lv_digests[0].hash;
    ctx->hlen = lv_digests[0].hlen;
    return ctx;
}

static void lv_sig_freectx(void *vctx)
{
    struct lv_sigctx *ctx = vctx;

    /* Defensive: libcrypto only frees live contexts. */
    if (ctx == NULL)
        return; /* GCOV_EXCL_LINE */
    OPENSSL_free(ctx->buf);
    OPENSSL_free(ctx);
}

static void *lv_sig_dupctx(void *vctx)
{
    const struct lv_sigctx *src = vctx;
    struct lv_sigctx *ctx = OPENSSL_malloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL; /* GCOV_EXCL_LINE: out of memory */
    *ctx = *src;
    ctx->buf = NULL;
    ctx->cap = 0;
    if (src->len > 0) {
        if ((ctx->buf = OPENSSL_memdup(src->buf, src->len)) == NULL) {
            OPENSSL_free(ctx); /* GCOV_EXCL_LINE: out of memory */
            return NULL; /* GCOV_EXCL_LINE: out of memory */
        }
        ctx->cap = src->len;
    }
    return ctx;
}

static int lv_sig_set_ctx_params(void *vctx, const OSSL_PARAM params[]);

static int lv_sig_digest_sign_init(void *vctx, const char *mdname, void *provkey,
                                   const OSSL_PARAM params[])
{
    struct lv_sigctx *ctx = vctx;
    const struct lv_key *key = provkey != NULL ? provkey : ctx->key;

    if (getenv("LAAVAT_PROVIDER_DEPTH") != NULL) {
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "refusing to sign inside signing-tool");
        return 0;
    }
    if (key == NULL || key->type != ctx->alg->key_type) {
        /* GCOV_EXCL_START: unreachable: libcrypto only passes the
           operation's own type-consistent key. */
        lv_error(ctx->pc, LV_R_UNSUPPORTED_KEY, "the key does not fit this signature algorithm");
        return 0;
        /* GCOV_EXCL_STOP */
    }
    ctx->key = key;
    ctx->pad_mode = ctx->alg->default_pad_mode;
    ctx->saltlen = LV_SALTLEN_DIGEST;
    ctx->mgf1 = NULL;
    ctx->len = 0;
    return lv_set_digest(ctx, mdname) && lv_sig_set_ctx_params(ctx, params);
}

static int lv_sig_digest_sign_update(void *vctx, const unsigned char *data, size_t datalen)
{
    struct lv_sigctx *ctx = vctx;
    unsigned char *buf;
    size_t need, cap;

    if (datalen == 0)
        return 1;
    if (datalen > LV_TBS_MAX - ctx->len) {
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "data to sign exceeds 256 MiB");
        return 0;
    }
    need = ctx->len + datalen;
    if (need > ctx->cap) {
        cap = ctx->cap < 4096 ? 4096 : ctx->cap;
        while (cap < need)
            cap = cap > LV_TBS_MAX / 2 ? LV_TBS_MAX : cap * 2;
        if ((buf = OPENSSL_realloc(ctx->buf, cap)) == NULL) {
            lv_error(ctx->pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: out of memory */
            return 0; /* GCOV_EXCL_LINE: out of memory */
        }
        ctx->buf = buf;
        ctx->cap = cap;
    }
    memcpy(ctx->buf + ctx->len, data, datalen);
    ctx->len = need;
    return 1;
}

/* signing-tool's signature, accepted only when it verifies with the reference's public key. */
static int lv_check(const struct lv_sigctx *ctx, const unsigned char *tbs, size_t tbslen,
                    const unsigned char *sig, size_t siglen)
{
    EVP_PKEY_CTX *vpctx;
    EVP_MD_CTX *mctx;
    int ok;

    ERR_set_mark();
    mctx = lv_verify_ctx(ctx, &vpctx);
    ok = mctx != NULL && EVP_DigestVerify(mctx, sig, siglen, tbs, tbslen) == 1;
    ERR_pop_to_mark();
    if (mctx == NULL)
        /* GCOV_EXCL_START: only via the excluded lv_verify_ctx failure */
        lv_error(ctx->pc, LV_R_INTERNAL, "cannot set up the check of the signature from signing-tool");
        /* GCOV_EXCL_STOP */
    else if (!ok)
        lv_error(ctx->pc, LV_R_BAD_SIGNATURE,
                 "the signature from signing-tool does not verify with the public key in the key reference %s/%s",
                 ctx->key->product_id, ctx->key->operation_id);
    EVP_MD_CTX_free(mctx);
    return ok;
}

/* A size query (sig == NULL) makes no request; anything else makes exactly one. */
static int lv_sign(struct lv_sigctx *ctx, const unsigned char *tbs, size_t tbslen,
                   unsigned char *sig, size_t *siglen, size_t sigsize)
{
    unsigned char *rsig = NULL;
    size_t rlen = 0;
    int size, saltlen;

    if (ctx->key == NULL) {
        /* GCOV_EXCL_START: libcrypto always inits before signing */
        lv_error(ctx->pc, LV_R_INTERNAL, "the signature context is not initialised");
        return 0;
        /* GCOV_EXCL_STOP */
    }
    if ((size = EVP_PKEY_get_size(ctx->key->pub)) <= 0) {
        /* GCOV_EXCL_START: validated keys always report a size */
        lv_error(ctx->pc, LV_R_INTERNAL, "cannot get the signature size of the key");
        return 0;
        /* GCOV_EXCL_STOP */
    }
    if (sig == NULL) {
        *siglen = (size_t)size;
        return 1;
    }
    if (sigsize < (size_t)size) {
        lv_error(ctx->pc, LV_R_INTERNAL, "the signature buffer is %zu bytes; %d needed", sigsize, size);
        return 0;
    }
    if (tbslen > LV_TBS_MAX) {
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "data to sign exceeds 256 MiB");
        return 0;
    }
    if ((saltlen = ctx->alg->pss_saltlen(ctx)) < -1
        || !lv_remote_sign(ctx->pc, ctx->key, ctx->hash, saltlen, tbs, tbslen, &rsig, &rlen))
        return 0;
    if (!lv_check(ctx, tbs, tbslen, rsig, rlen)) {
        OPENSSL_free(rsig);
        return 0;
    }
    memcpy(sig, rsig, rlen);
    *siglen = rlen;
    OPENSSL_free(rsig);
    return 1;
}

static int lv_sig_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    struct lv_sigctx *ctx = vctx;

    return lv_sign(ctx, ctx->buf, ctx->len, sig, siglen, sigsize);
}

static int lv_sig_digest_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                              const unsigned char *tbs, size_t tbslen)
{
    return lv_sign(vctx, tbs, tbslen, sig, siglen, sigsize);
}

static int lv_sig_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    struct lv_sigctx *ctx = vctx;
    OSSL_PARAM *p;

    /* Defensive: libcrypto never queries a NULL context. */
    if (ctx == NULL)
        return 0; /* GCOV_EXCL_LINE */
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID)) != NULL) {
        OSSL_PARAM q[2] = { OSSL_PARAM_END, OSSL_PARAM_END };
        EVP_PKEY_CTX *vpctx;
        EVP_MD_CTX *mctx;
        int ok;

        if (ctx->key == NULL)
            return 0; /* GCOV_EXCL_LINE: unreachable: no pre-key readings */
        q[0] = *p;
        mctx = lv_verify_ctx(ctx, &vpctx);
        ok = mctx != NULL && EVP_PKEY_CTX_get_params(vpctx, q) > 0;
        p->return_size = q[0].return_size;
        EVP_MD_CTX_free(mctx);
        if (!ok)
            return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ctx->mdname))
        return 0; /* GCOV_EXCL_LINE: caller buffer mismatch only */
    return ctx->alg->get_params(ctx, params);
}

static int lv_sig_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    struct lv_sigctx *ctx = vctx;
    const OSSL_PARAM *p;
    const char *name = NULL;

    /* Defensive: libcrypto never sets on a NULL context. */
    if (ctx == NULL)
        return 0; /* GCOV_EXCL_LINE */
    if (params == NULL)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL
        && (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || !lv_set_digest(ctx, name)))
        return 0;
    return ctx->alg->set_params(ctx, params);
}

/* RSA */

static const OSSL_PARAM lv_rsa_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM lv_rsa_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const struct { const char *name; int saltlen; } lv_saltlen_names[] = {
    { "digest", LV_SALTLEN_DIGEST },
    { "auto", LV_SALTLEN_AUTO },
    { "max", LV_SALTLEN_MAX },
    { "auto-digestmax", LV_SALTLEN_AUTO_DIGESTMAX },
};

/* The PSS salt length to use with the key, or -1 after lv_error(). */
static int lv_rsa_salt(const struct lv_sigctx *ctx)
{
    int bits = EVP_PKEY_get_bits(ctx->key->pub);
    int max = (bits - 1 + 7) / 8 - ctx->hlen - 2; /* emLen - hLen - 2, emLen = ceil((modBits - 1) / 8) */

    if (bits <= 0 || max < 0) {
        /* GCOV_EXCL_START: our RSA sizes (>= 2048) and digests (<= 512 bits)
           keep max >= 190, and validated keys always report bits */
        lv_error(ctx->pc, LV_R_INTERNAL, "cannot get the PSS salt length for the key");
        return -1;
        /* GCOV_EXCL_STOP */
    }
    switch (ctx->saltlen) {
    case LV_SALTLEN_DIGEST:
        if (ctx->hlen <= max)
            return ctx->hlen;
        break; /* GCOV_EXCL_LINE: hlen <= max by the same arithmetic */
    case LV_SALTLEN_AUTO:
    case LV_SALTLEN_MAX:
        return max;
    case LV_SALTLEN_AUTO_DIGESTMAX:
        return ctx->hlen < max ? ctx->hlen : max;
    default:
        if (ctx->saltlen >= 0 && ctx->saltlen <= max)
            return ctx->saltlen;
        break;
    }
    lv_error(ctx->pc, LV_R_UNSUPPORTED, "PSS salt length %d is too long for the key; at most %d",
             ctx->saltlen == LV_SALTLEN_DIGEST ? ctx->hlen : ctx->saltlen, max);
    return -1;
}

static int lv_rsa_check_mgf1(const struct lv_sigctx *ctx)
{
    if (ctx->mgf1 == NULL || strcmp(ctx->mgf1, ctx->mdname) == 0)
        return 1;
    lv_error(ctx->pc, LV_R_UNSUPPORTED, "MGF1 digest must be the signature digest");
    return 0;
}

static int lv_rsa_setup_verify(const struct lv_sigctx *ctx, EVP_PKEY_CTX *vctx)
{
    int salt;

    if (EVP_PKEY_CTX_set_rsa_padding(vctx, ctx->pad_mode) <= 0)
        return 0; /* GCOV_EXCL_LINE: the default provider accepts our validated modes */
    if (ctx->pad_mode != RSA_PKCS1_PSS_PADDING)
        return 1;
    return (salt = lv_rsa_salt(ctx)) >= 0
        && EVP_PKEY_CTX_set_rsa_pss_saltlen(vctx, salt) > 0
        && EVP_PKEY_CTX_set_rsa_mgf1_md_name(vctx, ctx->mdname, NULL) > 0;
}

static int lv_rsa_pss_saltlen(const struct lv_sigctx *ctx)
{
    int salt;

    if (ctx->pad_mode != RSA_PKCS1_PSS_PADDING)
        return -1;
    if (!lv_rsa_check_mgf1(ctx) || (salt = lv_rsa_salt(ctx)) < 0)
        return -2;
    return salt;
}

static int lv_rsa_get_params(struct lv_sigctx *ctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_PAD_MODE);
    char num[16];
    int salt;
    size_t i;

    if (p != NULL) {
        switch (p->data_type) {
        case OSSL_PARAM_INTEGER:
            if (!OSSL_PARAM_set_int(p, ctx->pad_mode))
                return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
            break;
        case OSSL_PARAM_UTF8_STRING:
            if (!OSSL_PARAM_set_utf8_string(p, ctx->pad_mode == RSA_PKCS1_PSS_PADDING
                                                   ? OSSL_PKEY_RSA_PAD_MODE_PSS
                                                   : OSSL_PKEY_RSA_PAD_MODE_PKCSV15))
                return 0; /* GCOV_EXCL_LINE: caller buffer mismatch only */
            break;
        default: /* GCOV_EXCL_LINE: no caller sends mistyped params */
            return 0; /* GCOV_EXCL_LINE: no caller sends mistyped params */
        }
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) != NULL) {
        /* The length that will be used, once there is a key; until then, what was asked for. */
        salt = ctx->saltlen;
        if (ctx->key != NULL && ctx->pad_mode == RSA_PKCS1_PSS_PADDING && (salt = lv_rsa_salt(ctx)) < 0)
            return 0;
        switch (p->data_type) {
        case OSSL_PARAM_INTEGER:
            if (!OSSL_PARAM_set_int(p, salt))
                return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
            break;
        case OSSL_PARAM_UTF8_STRING:
            snprintf(num, sizeof(num), "%d", salt);
            for (i = 0; i < sizeof(lv_saltlen_names) / sizeof(lv_saltlen_names[0]); i++)
                if (lv_saltlen_names[i].saltlen == salt)
                    break;
            if (!OSSL_PARAM_set_utf8_string(p, i < sizeof(lv_saltlen_names) / sizeof(lv_saltlen_names[0])
                                                   ? lv_saltlen_names[i].name
                                                   : num))
                return 0; /* GCOV_EXCL_LINE: caller buffer mismatch only */
            break;
        default: /* GCOV_EXCL_LINE: no caller sends mistyped params */
            return 0; /* GCOV_EXCL_LINE: no caller sends mistyped params */
        }
    }
    /* MGF1 is always the signature digest (anything else is refused). */
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ctx->mdname))
        return 0; /* GCOV_EXCL_LINE: caller buffer mismatch only */
    return 1;
}

static int lv_rsa_set_pad_mode(struct lv_sigctx *ctx, const OSSL_PARAM *p)
{
    const char *name = NULL;
    int mode = -1;

    switch (p->data_type) {
    case OSSL_PARAM_INTEGER:
        if (!OSSL_PARAM_get_int(p, &mode))
            return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
        break;
    case OSSL_PARAM_UTF8_STRING:
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name))
            return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
        if (strcmp(name, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0)
            mode = RSA_PKCS1_PADDING;
        else if (strcmp(name, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0)
            mode = RSA_PKCS1_PSS_PADDING;
        break;
    default: /* GCOV_EXCL_LINE: no caller sends mistyped params */
        return 0; /* GCOV_EXCL_LINE: no caller sends mistyped params */
    }
    if (mode == RSA_PKCS1_PADDING || mode == RSA_PKCS1_PSS_PADDING) {
        ctx->pad_mode = mode;
        return 1;
    }
    if (name != NULL)
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "RSA padding mode %s is not supported; use pkcs1 or pss", name);
    else
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "RSA padding mode %d is not supported; use pkcs1 or pss", mode);
    return 0;
}

/* An int, or "digest", "auto", "max", "auto-digestmax" or a decimal number; either way
   {-4..-1} or [1..65535]. 0 is refused: the server treats it as unset, so the
   provider fails fast instead of signing with an unintended salt length. */
static int lv_rsa_set_saltlen(struct lv_sigctx *ctx, const OSSL_PARAM *p)
{
    const char *name = NULL;
    char *end;
    long v;
    size_t i;
    int salt;

    switch (p->data_type) {
    case OSSL_PARAM_INTEGER:
        if (!OSSL_PARAM_get_int(p, &salt))
            return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
        if ((salt >= LV_SALTLEN_AUTO_DIGESTMAX && salt <= LV_SALTLEN_DIGEST)
            || (salt >= 1 && salt <= 0xffff)) {
            ctx->saltlen = salt;
            return 1;
        }
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "PSS salt length %d is not valid", salt);
        return 0;
    case OSSL_PARAM_UTF8_STRING:
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name))
            return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
        for (i = 0; i < sizeof(lv_saltlen_names) / sizeof(lv_saltlen_names[0]); i++)
            if (strcmp(name, lv_saltlen_names[i].name) == 0) {
                ctx->saltlen = lv_saltlen_names[i].saltlen;
                return 1;
            }
        v = strtol(name, &end, 10);
        if (name[0] != '\0' && *end == '\0'
            && ((v >= LV_SALTLEN_AUTO_DIGESTMAX && v <= LV_SALTLEN_DIGEST)
                || (v >= 1 && v <= 0xffff))) {
            ctx->saltlen = (int)v;
            return 1;
        }
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "PSS salt length %s is not valid", name);
        return 0;
    default: /* GCOV_EXCL_LINE: no caller sends mistyped params */
        return 0; /* GCOV_EXCL_LINE: no caller sends mistyped params */
    }
}

/* The padding mode is applied first, so one array may list it after the PSS parameters. Like the
   default provider, PSS parameters are refused unless PSS padding is already chosen: under PKCS#1
   v1.5 they would be ignored silently. */
static int lv_rsa_set_params(struct lv_sigctx *ctx, const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;
    const char *name = NULL;
    int i;

    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE)) != NULL
        && !lv_rsa_set_pad_mode(ctx, p))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) != NULL) {
        if (ctx->pad_mode != RSA_PKCS1_PSS_PADDING) {
            lv_error(ctx->pc, LV_R_UNSUPPORTED, "PSS salt length can only be set after PSS padding");
            return 0;
        }
        if (!lv_rsa_set_saltlen(ctx, p))
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) != NULL) {
        if (ctx->pad_mode != RSA_PKCS1_PSS_PADDING) {
            lv_error(ctx->pc, LV_R_UNSUPPORTED, "MGF1 digest can only be set after PSS padding");
            return 0;
        }
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name))
            return 0; /* GCOV_EXCL_LINE: caller type mismatch only */
        if ((i = lv_find_digest(ctx, name)) < 0)
            return 0;
        ctx->mgf1 = lv_digests[i].mdname;
        /* Refused here already, so that the error names the option; checked again when signing. */
        return lv_rsa_check_mgf1(ctx);
    }
    return 1;
}

static const struct lv_sigalg lv_rsa_alg = {
    EVP_PKEY_RSA, RSA_PKCS1_PADDING, lv_rsa_gettable, lv_rsa_settable,
    lv_rsa_setup_verify, lv_rsa_pss_saltlen, lv_rsa_get_params, lv_rsa_set_params,
};

/* ECDSA: no parameters of its own; signing-tool's DER signature is passed through. */

static const OSSL_PARAM lv_ecdsa_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM lv_ecdsa_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static int lv_ecdsa_setup_verify(const struct lv_sigctx *ctx, EVP_PKEY_CTX *vctx)
{
    (void)ctx, (void)vctx;
    return 1;
}

static int lv_ecdsa_pss_saltlen(const struct lv_sigctx *ctx)
{
    (void)ctx;
    return -1;
}

static int lv_ecdsa_get_params(struct lv_sigctx *ctx, OSSL_PARAM params[])
{
    (void)ctx, (void)params;
    return 1;
}

static int lv_ecdsa_set_params(struct lv_sigctx *ctx, const OSSL_PARAM params[])
{
    if (OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE) != NULL
        || OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN) != NULL
        || OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST) != NULL) {
        lv_error(ctx->pc, LV_R_UNSUPPORTED, "ECDSA takes no padding or PSS parameters");
        return 0;
    }
    return 1;
}

static const struct lv_sigalg lv_ecdsa_alg = {
    EVP_PKEY_EC, 0, lv_ecdsa_gettable, lv_ecdsa_settable,
    lv_ecdsa_setup_verify, lv_ecdsa_pss_saltlen, lv_ecdsa_get_params, lv_ecdsa_set_params,
};

/* Dispatch tables: the shared functions plus the per-type ones that cannot reach ctx->alg
   (newctx, and the parameter tables, which libcrypto may ask for without a context). */
#define LV_SIGNATURE_FUNCTIONS(t)                                                                \
    static void *lv_##t##_newctx(void *provctx, const char *propq)                               \
    {                                                                                            \
        (void)propq;                                                                             \
        return lv_sig_newctx(provctx, &lv_##t##_alg);                                            \
    }                                                                                            \
    static const OSSL_PARAM *lv_##t##_gettable_ctx_params(void *ctx, void *provctx)              \
    {                                                                                            \
        (void)ctx, (void)provctx;                                                                \
        return lv_##t##_alg.gettable;                                                            \
    }                                                                                            \
    static const OSSL_PARAM *lv_##t##_settable_ctx_params(void *ctx, void *provctx)              \
    {                                                                                            \
        (void)ctx, (void)provctx;                                                                \
        return lv_##t##_alg.settable;                                                            \
    }                                                                                            \
    const OSSL_DISPATCH lv_##t##_signature_functions[] = {                                       \
        { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))lv_##t##_newctx },                         \
        { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))lv_sig_freectx },                         \
        { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))lv_sig_dupctx },                           \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))lv_sig_digest_sign_init },       \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))lv_sig_digest_sign_update },   \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))lv_sig_digest_sign_final },     \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))lv_sig_digest_sign },                 \
        { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))lv_sig_get_ctx_params },           \
        { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,                                               \
          (void (*)(void))lv_##t##_gettable_ctx_params },                                        \
        { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))lv_sig_set_ctx_params },           \
        { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,                                               \
          (void (*)(void))lv_##t##_settable_ctx_params },                                        \
        { 0, NULL }                                                                              \
    }

LV_SIGNATURE_FUNCTIONS(rsa);
LV_SIGNATURE_FUNCTIONS(ecdsa);
