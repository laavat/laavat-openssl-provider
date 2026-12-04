/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#ifndef LAAVAT_KEYREF_H
#define LAAVAT_KEYREF_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include <openssl/core.h>
#include <openssl/types.h>

struct lv_provctx;

#define LV_PEM_LABEL "LAAVAT KEY REFERENCE"
#define LV_KEYREF_STRUCTURE "laavat-keyref"
#define LV_ID_MAX 128

/* Far above any reference we accept (an RSA-4096 one is under 900 bytes). */
#define LV_KEYREF_MAX_DER 16384

/* A decoded key reference, shared by reference count. The decoder and every
   EVP_PKEY built from the reference hold their own reference, so two EVP_PKEYs
   may share one lv_key; every field is immutable after creation (the decoder
   sets pc before the key can be shared). The count is atomic because the last
   two owners may release concurrently, and it travels with the object, so a
   libcrypto that copies the reference bytes instead of the pointer still
   shares the one counter: every copy points at the same lv_key. */
struct lv_key {
    atomic_int refcnt; /* owned references; the key is freed at zero */
    char product_id[LV_ID_MAX + 1], operation_id[LV_ID_MAX + 1];
    EVP_PKEY *pub;            /* decoded in the default provider */
    int type;                 /* EVP_PKEY_RSA or EVP_PKEY_EC */
    unsigned char *spki; size_t spki_len;
    const struct lv_provctx *pc; /* for error reporting; set by the decoder */
};

/* NULL with *why set (static text) on any refusal: non-strict DER, trailing bytes, version != 1,
   ids outside the allowed charset or length, a key type or size outside the supported ones. */
struct lv_key *lv_key_from_der(OSSL_LIB_CTX *libctx, const unsigned char *der, size_t len, const char **why);
/* A new owned reference to a shared key; key must not be NULL. */
void lv_key_up_ref(struct lv_key *key);
/* Releases one reference, freeing the key at zero; NULL-safe. */
void lv_key_free(struct lv_key *key);

/* The object reference decoders hand to keymgmt load(). It is 16 bytes on purpose: other providers'
   load() functions accept only pointer-sized references, so they refuse ours instead of misreading it. */
#define LV_KEY_REF_MAGIC UINT64_C(0x4c41415641545631) /* "LAAVATV1" */
struct lv_key_ref { uint64_t magic; struct lv_key *key; };

/* Dispatch tables (decoder.c, keymgmt.c). */
extern const OSSL_DISPATCH lv_pem_decoder_functions[];
extern const OSSL_DISPATCH lv_der_rsa_decoder_functions[];
extern const OSSL_DISPATCH lv_der_ec_decoder_functions[];
extern const OSSL_DISPATCH lv_rsa_keymgmt_functions[];
extern const OSSL_DISPATCH lv_ec_keymgmt_functions[];

#endif
