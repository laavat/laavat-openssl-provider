/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
/*
 * probe: shared C test helper, one subcommand per check.
 *   store-roundtrip <ref.pem> <cnf>: loads the reference through OSSL_STORE
 *   with <cnf> as the OpenSSL config, reads the key size back through keymgmt
 *   get_params, frees everything; exits 0 only on full success.
 *   dup-key <ref.pem> <cnf>: loads the reference through OSSL_STORE, dups the
 *   key with EVP_PKEY_dup, compares the DER of both, frees the original,
 *   reads the key size back from the dup, then signs a fixed message with the
 *   dup and writes the raw signature to stdout; exits 0 only on full success.
 *   dup-guard <ref.pem> <cnf>: loads the reference through OSSL_STORE and
 *   attempts a parameter-only copy onto an empty key with
 *   EVP_PKEY_copy_parameters; exits 0 only if libcrypto refused it (the DUP
 *   guard held and no signing capability leaked into the copy).
 *   der-cap <cnf>: feeds 1 MiB of garbage at OUR DER decoder explicitly
 *   (provider=laavat) behind a byte-counting BIO, then a 100-byte control;
 *   prints both byte counts; exits 0 only on clean refusal of both with the
 *   big feed stopped at the 16 KiB cap and the control fully read.
 *   sigint-saltlen <int-value> <ref.pem> <cnf>: STORE-loads the keyref, inits
 *   an RSA DigestSign context (SHA256), sets pad mode PSS and the salt length
 *   as OSSL_PARAM_INTEGERs; exits 0 if the provider accepts, 1 if it refuses,
 *   2 on harness/setup error. On accept it prints the salt length read back
 *   as an INTEGER (salt-int=%d).
 *   sig-algid-smallbuf <ref.pem> <cnf>: STORE-loads the keyref, inits an RSA
 *   DigestSign context (SHA256), reads the algorithm ID back into a roomy
 *   buffer (which must succeed) and then into a 1-byte buffer; exits 1 if
 *   the provider refuses the undersized readback, 0 if it accepts it, 2 on
 *   harness/setup error.
 *   sigchld-echild <ref.pem> <cnf>: sets SA_NOCLDWAIT, then signs once like
 *   sign-many's one-shot path; the wait then fails with ECHILD, so this exits
 *   1 with the provider's "ended while waiting" error, like any failure.
 * The signature-context subcommands below take only <ref.pem> and read the
 * config from OPENSSL_CONF, like sign-many; their drivers pass
 * env=dict(s.env, OPENSSL_CONF=str(s.cnf)).
 *   dup-sigctx <ref.pem>: inits an RSA DigestSign context (SHA256), feeds one
 *   update, dups the context, finals both; exits 0 only if both finals
 *   succeeded and the signatures are byte-equal.
 *   small-sigbuf <ref.pem>: one-shot signs into a buffer one byte short of
 *   the size query; exits 1 with the provider's "signature buffer" error,
 *   like any failure.
 *   sig-getparams <ref.pem>: inits an RSA DigestSign context (SHA256) with
 *   the key, sets PSS with salt "max", prints the pad/salt readings; exits 0
 *   only if every set and get worked. There is no pre-key reading:
 *   libcrypto creates the provider context at init, always with the key.
 *   tbs-over-cap <ref.pem>: feeds 257 one-MiB updates; exits 1 with the
 *   provider's 256 MiB error from the 257th, like any failure.
 *   tbs-oneshot-over-cap <ref.pem>: one one-shot sign of 257 MiB; exits 1
 *   with the provider's 256 MiB error, like any failure.
 *   sig-defaults <ref.pem>: inits an RSA DigestSign context (SHA256), prints
 *   the pad/salt/MGF1/digest readings before any PSS selection; exits 0 only
 *   if every get worked.
 * The set/get subcommands below take <cnf> explicitly, like the older ones:
 *   sigset-digest <name> <ref.pem> <cnf>: sets the digest to <name> (UTF8);
 *   exits 0 if the provider accepts (printing the readback), 1 if it refuses,
 *   2 on harness/setup error.
 *   sigset-pad <value> <ref.pem> <cnf>: sets the pad mode; a fully numeric
 *   <value> goes as an INTEGER, anything else as a UTF8 string; exits
 *   0/1/2 like sigset-digest, printing the readback on accept.
 *   key-eq <refA.pem> <refB.pem> <cnf>: prints equal=0/1 for the two
 *   references; exits 0 unless setup fails.
 *   key-gettable <ref.pem> <cnf>: prints the key's gettable parameter names;
 *   exits 0 only if the table was returned.
 * There is deliberately no key-mismatch subcommand: libcrypto always derives
 * the signature operation from the key, so a mismatched key cannot reach the
 * provider's digest_sign_init through any public API.
 * Exits 2 on bad usage, 1 on any failure; frees everything first, for valgrind/ASan.
 */
#define _POSIX_C_SOURCE 200809L /* sigaction, SA_NOCLDWAIT */
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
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

/* 1 after a full STORE-load + get_params + free round-trip; 0 on any failure. */
static int store_roundtrip(const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    int bits = 0, ok = 0;

    if (settings == NULL)
        return 0;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    params[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();
    ok = EVP_PKEY_get_params(pkey, params) == 1 && bits > 0;

done:
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return ok;
}

/* The message dup-key signs; the pytest driver verifies against the same bytes. */
static const unsigned char dup_msg[] = "dup-key signs with the duplicate";

/* 1 after a full STORE-load + dup + DER-compare + use-the-dup-after-free +
   sign-with-the-dup (the raw signature goes to stdout); 0 on failure. */
static int dup_key(const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL, *dup = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char *der1 = NULL, *der2 = NULL, *sig = NULL;
    size_t siglen = 0;
    int len1 = 0, len2 = 0, bits = 0, ok = 0;
    OSSL_PARAM params[2];

    if (settings == NULL)
        return 0;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    if ((dup = EVP_PKEY_dup(pkey)) == NULL)
        goto done;
    len1 = i2d_PUBKEY(pkey, &der1);
    len2 = i2d_PUBKEY(dup, &der2);
    if (len1 <= 0 || len1 != len2 || memcmp(der1, der2, (size_t)len1) != 0)
        goto done;
    /* The dup must stand alone: free the original, then use the dup. */
    EVP_PKEY_free(pkey);
    pkey = NULL;
    params[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_get_params(dup, params) != 1 || bits <= 0)
        goto done;
    /* ... and it must still carry the remote ids: sign with it. */
    if ((mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, dup, NULL) != 1
        || EVP_DigestSign(mctx, NULL, &siglen, dup_msg, sizeof(dup_msg) - 1) != 1
        || (sig = OPENSSL_malloc(siglen)) == NULL
        || EVP_DigestSign(mctx, sig, &siglen, dup_msg, sizeof(dup_msg) - 1) != 1
        || fwrite(sig, 1, siglen, stdout) != siglen)
        goto done;
    ok = 1;

done:
    OPENSSL_free(sig);
    OPENSSL_free(der1);
    OPENSSL_free(der2);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(dup);
    OPENSSL_INIT_free(settings);
    return ok;
}

/* 1 when the parameter-only copy onto an empty key was REFUSED; 0 when it
   succeeded (signing capability leaked) or on harness failure. */
static int dup_guard(const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *to = NULL, *from = NULL;
    int ok = 0;

    if (settings == NULL)
        return 0;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((from = load_key(pem_path)) == NULL || (to = EVP_PKEY_new()) == NULL)
        goto done;
    if (EVP_PKEY_copy_parameters(to, from) == 1) {
        fprintf(stderr, "dup-guard: parameter-only copy onto an empty key succeeded\n");
        ERR_clear_error();
        goto done;
    }
    ERR_clear_error();
    ok = 1;

done:
    EVP_PKEY_free(to);
    EVP_PKEY_free(from);
    OPENSSL_INIT_free(settings);
    return ok;
}

/* --- der-cap: a filter BIO counting the bytes read through it --- */

static int count_new(BIO *bio)
{
    size_t *bytes = OPENSSL_zalloc(sizeof(*bytes));

    if (bytes == NULL)
        return 0;
    BIO_set_data(bio, bytes);
    BIO_set_init(bio, 1);
    return 1;
}

static int count_free(BIO *bio)
{
    OPENSSL_free(BIO_get_data(bio));
    BIO_set_data(bio, NULL);
    BIO_set_init(bio, 0);
    return 1;
}

static int count_read(BIO *bio, char *out, int outl)
{
    BIO *next = BIO_next(bio);
    size_t *bytes = BIO_get_data(bio);
    int n;

    if (next == NULL || out == NULL || outl <= 0)
        return 0;
    BIO_clear_retry_flags(bio);
    n = BIO_read(next, out, outl);
    if (n > 0)
        *bytes += (size_t)n;
    else
        BIO_copy_next_retry(bio);
    return n;
}

static int count_write(BIO *bio, const char *in, int inl)
{
    return BIO_next(bio) == NULL ? 0 : BIO_write(BIO_next(bio), in, inl);
}

static int count_puts(BIO *bio, const char *str)
{
    return BIO_next(bio) == NULL ? -1 : BIO_puts(BIO_next(bio), str);
}

static int count_gets(BIO *bio, char *buf, int size)
{
    return BIO_next(bio) == NULL ? -1 : BIO_gets(BIO_next(bio), buf, size);
}

static long count_ctrl(BIO *bio, int cmd, long larg, void *parg)
{
    return BIO_next(bio) == NULL ? 0 : BIO_ctrl(BIO_next(bio), cmd, larg, parg);
}

static BIO_METHOD *count_method(void)
{
    static BIO_METHOD *meth = NULL;

    if (meth == NULL) {
        if ((meth = BIO_meth_new(BIO_TYPE_FILTER | BIO_get_new_index(), "byte counter")) == NULL)
            return NULL;
        BIO_meth_set_write(meth, count_write);
        BIO_meth_set_read(meth, count_read);
        BIO_meth_set_puts(meth, count_puts);
        BIO_meth_set_gets(meth, count_gets);
        BIO_meth_set_ctrl(meth, count_ctrl);
        BIO_meth_set_create(meth, count_new);
        BIO_meth_set_destroy(meth, count_free);
    }
    return meth;
}

/* Feeds size bytes of 0xff at OUR RSA DER decoder explicitly and counts what
   it read: 1 on clean refusal (no key constructed) with *bytes_read set. */
static int der_cap_once(size_t size, size_t *bytes_read)
{
    unsigned char *garbage = OPENSSL_malloc(size);
    OSSL_DECODER_CTX *dctx = NULL;
    EVP_PKEY *pkey = NULL;
    BIO *mem = NULL, *count = NULL;
    int refused = 0;

    if (garbage == NULL)
        return 0;
    memset(garbage, 0xff, size);
    mem = BIO_new_mem_buf(garbage, (int)size);
    count = count_method() == NULL ? NULL : BIO_new(count_method());
    dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", "laavat-keyref", "RSA",
                                        OSSL_KEYMGMT_SELECT_KEYPAIR, NULL, "provider=laavat");
    if (mem == NULL || count == NULL || dctx == NULL)
        goto done;
    BIO_push(count, mem);
    mem = NULL; /* the chain owns it now */
    OSSL_DECODER_from_bio(dctx, count);
    refused = (pkey == NULL);
    *bytes_read = *(size_t *)BIO_get_data(count);
    ERR_clear_error();

done:
    EVP_PKEY_free(pkey);
    OSSL_DECODER_CTX_free(dctx);
    BIO_free_all(count);
    BIO_free(mem);
    OPENSSL_free(garbage);
    return refused;
}

/* 1 after OUR DER decoder cleanly refused 1 MiB of garbage having read at
   most the 16 KiB cap plus one probe byte above libcrypto's own peeking, and
   100 bytes having read at least the full 100 (the control proves the counter
   sees our decoder's reads); 0 otherwise. */
static int der_cap(const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    size_t big = 0, small = 0;
    int big_ok = 0, small_ok = 0, ok = 0;

    if (settings == NULL)
        return 0;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    big_ok = der_cap_once((size_t)1 << 20, &big);
    small_ok = der_cap_once(100, &small);
    printf("big refused=%d bytes=%zu\nsmall refused=%d bytes=%zu\n", big_ok, big, small_ok, small);
    /*
     * 16385 is LV_KEYREF_MAX_DER + 1: the cap, plus one byte to see past it.
     * libcrypto peeks a few bytes of its own before our decoder runs (8 on
     * 3.5: four 2-byte reads around a rewind), and 3.1's decoder stack
     * re-reads the whole feed after a rewind where 3.5 does not (32826
     * bytes on 3.1.8), so the budget allows one full re-read of the cap
     * plus whatever the control feed measured; still far below the 1 MiB
     * feed, which a missing cap would read whole and fail.
     */
    ok = big_ok && small_ok && small >= 100 && big <= 2 * (16385 + small);

done:
    OPENSSL_INIT_free(settings);
    return ok;
}

/* 0 if the provider ACCEPTED the INTEGER saltlen, 1 if it REFUSED, 2 on setup error. */
static int sigint_saltlen(const char *value, const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM params[3];
    char *end;
    long v;
    int pad = RSA_PKCS1_PSS_PADDING, salt, rc = 2;

    if (settings == NULL)
        return 2;
    if (value[0] == '\0' || (v = strtol(value, &end, 10)) > INT_MAX || v < INT_MIN || *end != '\0')
        goto done;
    salt = (int)v;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    if ((mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, &pctx, "SHA256", NULL, NULL, pkey, NULL) != 1)
        goto done;
    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PAD_MODE, &pad);
    params[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &salt);
    params[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(pctx, params) != 1) {
        rc = 1;
    } else {
        OSSL_PARAM get[2];
        int back = 0;

        /* Prove the value was stored, not merely validated. */
        get[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &back);
        get[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_get_params(pctx, get) != 1) {
            rc = 2;
        } else {
            printf("salt-int=%d\n", back);
            rc = 0;
        }
    }

done:
    if (rc != 0)
        ERR_print_errors_fp(stderr);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return rc;
}

/* 1 if the provider REFUSED the undersized algorithm-id readback, 0 if it
   ACCEPTED it, 2 on harness/setup error. A roomy readback must succeed
   first, proving the get path works and the refusal is about the size. */
static int sig_algid_smallbuf(const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM get[2];
    unsigned char big[64], small[1];
    int rc = 2;

    if (settings == NULL)
        return 2;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    if ((mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, &pctx, "SHA256", NULL, NULL, pkey, NULL) != 1)
        goto done;
    get[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, big, sizeof(big));
    get[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_get_params(pctx, get) != 1)
        goto done;
    get[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, small, sizeof(small));
    if (EVP_PKEY_CTX_get_params(pctx, get) != 1) {
        printf("algid-smallbuf refused\n");
        rc = 1;
    } else {
        rc = 0;
    }

done:
    if (rc != 0)
        ERR_print_errors_fp(stderr);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return rc;
}

/* 1 when the one-shot sign SUCCEEDED (unexpected under SA_NOCLDWAIT); 0 when it
   failed, so main prints the queue and exits 1. The pytest driver asserts the
   failure is the clean ECHILD one and the tmpdir is empty. */
static int sigchld_echild(const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char data[100], *sig = NULL;
    size_t siglen = 0;
    struct sigaction sa;
    int ok = 0;

    if (settings == NULL)
        return 0;
    /* With SA_NOCLDWAIT the child is reaped before waitpid runs: ECHILD. */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sa.sa_flags = SA_NOCLDWAIT;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGCHLD, &sa, NULL) != 0)
        goto done;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    memset(data, 's', sizeof(data));
    if ((mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, pkey, NULL) != 1
        || EVP_DigestSign(mctx, NULL, &siglen, data, sizeof(data)) != 1
        || (sig = OPENSSL_malloc(siglen)) == NULL
        || EVP_DigestSign(mctx, sig, &siglen, data, sizeof(data)) != 1)
        goto done;
    ok = 1;

done:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return ok;
}

/* 1 when both finals succeeded and the signatures are byte-equal; 0 otherwise. */
static int dup_sigctx(const char *pem_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL, *dup = NULL;
    unsigned char data[100], *sig1 = NULL, *sig2 = NULL;
    size_t len1 = 0, len2 = 0;
    int ok = 0;

    /* Like sign-many, the config comes from OPENSSL_CONF in the environment. */
    memset(data, 'd', sizeof(data));
    if ((pkey = load_key(pem_path)) == NULL
        || (mctx = EVP_MD_CTX_new()) == NULL
        || (dup = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, pkey, NULL) != 1
        || EVP_DigestSignUpdate(mctx, data, sizeof(data)) != 1
        || EVP_DigestSignUpdate(mctx, data, 0) != 1
        || EVP_MD_CTX_copy_ex(dup, mctx) != 1
        || EVP_DigestSignFinal(mctx, NULL, &len1) != 1
        || (sig1 = OPENSSL_malloc(len1)) == NULL
        || EVP_DigestSignFinal(mctx, sig1, &len1) != 1
        || EVP_DigestSignFinal(dup, NULL, &len2) != 1
        || (sig2 = OPENSSL_malloc(len2)) == NULL
        || EVP_DigestSignFinal(dup, sig2, &len2) != 1
        || len1 != len2 || memcmp(sig1, sig2, len1) != 0)
        goto done;
    ok = 1;

done:
    OPENSSL_free(sig1);
    OPENSSL_free(sig2);
    EVP_MD_CTX_free(dup);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok;
}

/* Always 0: success is the provider refusing the short buffer, and main then
   prints the queue ("the signature buffer is ...") and exits 1. Anything else
   is reported on stderr so the driver's message assertion fails loudly. */
static int small_sigbuf(const char *pem_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char data[100], *sig = NULL;
    size_t siglen = 0;

    /* Like sign-many, the config comes from OPENSSL_CONF in the environment. */
    memset(data, 's', sizeof(data));
    if ((pkey = load_key(pem_path)) == NULL
        || (mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, pkey, NULL) != 1
        || EVP_DigestSign(mctx, NULL, &siglen, data, sizeof(data)) != 1
        || siglen < 2
        || (sig = OPENSSL_malloc(siglen - 1)) == NULL) {
        fprintf(stderr, "small-sigbuf: setup failed\n");
        ERR_clear_error();
        goto done;
    }
    siglen -= 1;
    if (EVP_DigestSign(mctx, sig, &siglen, data, sizeof(data)) == 1) {
        fprintf(stderr, "small-sigbuf: undersized buffer accepted\n");
        ERR_clear_error();
    }
    /* Else the queue holds the provider's refusal; main prints it. */

done:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return 0;
}

/* Prints one line of pad/salt values read back from pctx; 1 on success. The
   int and string readings need separate calls: locate() finds each name once. */
static int print_sigparams(const char *tag, EVP_PKEY_CTX *pctx)
{
    OSSL_PARAM ints[3], strs[3];
    int pad = 0, salt = 0;
    char padname[32], saltname[32];

    ints[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PAD_MODE, &pad);
    ints[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &salt);
    ints[2] = OSSL_PARAM_construct_end();
    strs[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, padname,
                                               sizeof(padname));
    strs[1] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, saltname,
                                               sizeof(saltname));
    strs[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_get_params(pctx, ints) != 1 || EVP_PKEY_CTX_get_params(pctx, strs) != 1)
        return 0;
    printf("%s pad-int=%d pad-str=%s salt-int=%d salt-str=%s\n", tag, pad, padname, salt, saltname);
    return 1;
}

/* 1 after printing the pad/salt readings; 0 on any failure. */
static int sig_getparams(const char *pem_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD_CTX *mctx = NULL;
    OSSL_PARAM set[3];
    int ok = 0;

    /* Like sign-many, the config comes from OPENSSL_CONF in the environment. */
    set[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, "pss", 3);
    set[1] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, "max", 3);
    set[2] = OSSL_PARAM_construct_end();
    if ((pkey = load_key(pem_path)) == NULL
        || (mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, &pctx, "SHA256", NULL, NULL, pkey, NULL) != 1
        || EVP_PKEY_CTX_set_params(pctx, set) != 1
        || !print_sigparams("post-key", pctx))
        goto done;
    ok = 1;

done:
    EVP_MD_CTX_free(mctx); /* frees pctx too */
    EVP_PKEY_free(pkey);
    return ok;
}

/* Always 0: success is the 257th one-MiB update failing with the provider's
   cap error, which main then prints before exiting 1. Anything else is
   reported on stderr so the driver's message assertion fails loudly. */
static int tbs_over_cap(const char *pem_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char *chunk = NULL;
    int i = 0;

    /* Like sign-many, the config comes from OPENSSL_CONF in the environment. */
    if ((pkey = load_key(pem_path)) == NULL
        || (mctx = EVP_MD_CTX_new()) == NULL
        || (chunk = OPENSSL_malloc((size_t)1 << 20)) == NULL
        || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, pkey, NULL) != 1) {
        fprintf(stderr, "tbs-over-cap: setup failed\n");
        ERR_clear_error();
        goto done;
    }
    memset(chunk, 0, (size_t)1 << 20);
    for (i = 0; i < 257; i++)
        if (EVP_DigestSignUpdate(mctx, chunk, (size_t)1 << 20) != 1)
            break;
    if (i == 257) {
        fprintf(stderr, "tbs-over-cap: all 257 updates accepted, want the last rejected\n");
        ERR_clear_error();
    } else if (i != 256) {
        fprintf(stderr, "tbs-over-cap: update %d failed early, want only the 257th to fail\n",
                i + 1);
        ERR_clear_error();
    }
    /* Else the queue holds the provider's refusal; main prints it. */

done:
    OPENSSL_free(chunk);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return 0;
}

/* Always 0: success is the one-shot 257 MiB sign failing with the
   provider's cap error, which main then prints before exiting 1. Anything
   else is reported on stderr so the driver's message assertion fails loudly. */
static int tbs_oneshot_over_cap(const char *pem_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char *tbs = NULL, *sig = NULL;
    size_t siglen = 0;

    /* Like sign-many, the config comes from OPENSSL_CONF in the environment. */
    if ((pkey = load_key(pem_path)) == NULL
        || (mctx = EVP_MD_CTX_new()) == NULL
        || (tbs = OPENSSL_malloc(((size_t)257 << 20))) == NULL
        || EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL, pkey, NULL) != 1
        || EVP_DigestSign(mctx, NULL, &siglen, NULL, 0) != 1
        || (sig = OPENSSL_malloc(siglen)) == NULL) {
        fprintf(stderr, "tbs-oneshot-over-cap: setup failed\n");
        ERR_clear_error();
        goto done;
    }
    memset(tbs, 0, (size_t)257 << 20);
    if (EVP_DigestSign(mctx, sig, &siglen, tbs, (size_t)257 << 20) == 1) {
        fprintf(stderr, "tbs-oneshot-over-cap: 257 MiB one-shot accepted\n");
        ERR_clear_error();
    }
    /* Else the queue holds the provider's refusal; main prints it. */

done:
    OPENSSL_free(sig);
    OPENSSL_free(tbs);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return 0;
}

/* 1 after printing the default pad/salt/MGF1/digest readings; 0 on failure. */
static int sig_defaults(const char *pem_path)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD_CTX *mctx = NULL;
    OSSL_PARAM get[5];
    char pad[32], salt[32], mgf1[32], digest[32];
    int ok = 0;

    /* Like sign-many, the config comes from OPENSSL_CONF in the environment. */
    if ((pkey = load_key(pem_path)) == NULL
        || (mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, &pctx, "SHA256", NULL, NULL, pkey, NULL) != 1)
        goto done;
    get[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, pad, sizeof(pad));
    get[1] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, salt, sizeof(salt));
    get[2] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, mgf1, sizeof(mgf1));
    get[3] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest, sizeof(digest));
    get[4] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_get_params(pctx, get) != 1)
        goto done;
    printf("defaults pad-str=%s salt-str=%s mgf1=%s digest=%s\n", pad, salt, mgf1, digest);
    ok = 1;

done:
    EVP_MD_CTX_free(mctx); /* frees pctx too */
    EVP_PKEY_free(pkey);
    return ok;
}

/* 0 if the provider ACCEPTED the digest name, 1 if it REFUSED, 2 on setup error. */
static int sigset_digest(const char *value, const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM set[2], get[2];
    char back[32];
    int rc = 2;

    if (settings == NULL)
        return 2;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    if ((mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, &pctx, "SHA256", NULL, NULL, pkey, NULL) != 1)
        goto done;
    set[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, (char *)value, 0);
    set[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(pctx, set) != 1) {
        rc = 1;
    } else {
        /* Prove the value was stored, not merely validated. */
        get[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, back, sizeof(back));
        get[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_get_params(pctx, get) != 1) {
            rc = 2;
        } else {
            printf("digest=%s\n", back);
            rc = 0;
        }
    }

done:
    if (rc != 0)
        ERR_print_errors_fp(stderr);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return rc;
}

/* 0 if the provider ACCEPTED the pad mode, 1 if it REFUSED, 2 on setup error.
   A fully numeric value goes as an INTEGER, anything else as a UTF8 string. */
static int sigset_pad(const char *value, const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM set[2], get[2];
    char *end;
    char back[32];
    long v;
    int pad, rc = 2;

    if (settings == NULL)
        return 2;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL)
        goto done;
    if ((mctx = EVP_MD_CTX_new()) == NULL
        || EVP_DigestSignInit_ex(mctx, &pctx, "SHA256", NULL, NULL, pkey, NULL) != 1)
        goto done;
    if (value[0] != '\0' && (v = strtol(value, &end, 10)) <= INT_MAX
        && v >= INT_MIN && *end == '\0') {
        pad = (int)v;
        set[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PAD_MODE, &pad);
    } else {
        set[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, (char *)value, 0);
    }
    set[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(pctx, set) != 1) {
        rc = 1;
    } else {
        /* Prove the value was stored, not merely validated. */
        get[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, back, sizeof(back));
        get[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_get_params(pctx, get) != 1) {
            rc = 2;
        } else {
            printf("pad=%s\n", back);
            rc = 0;
        }
    }

done:
    if (rc != 0)
        ERR_print_errors_fp(stderr);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return rc;
}

/* 1 after printing equal=0/1 for the two references; 0 on setup failure. */
static int key_eq(const char *a_path, const char *b_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *a = NULL, *b = NULL;
    int ok = 0;

    if (settings == NULL)
        return 0;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((a = load_key(a_path)) == NULL || (b = load_key(b_path)) == NULL)
        goto done;
    printf("equal=%d\n", EVP_PKEY_eq(a, b) == 1);
    ERR_clear_error();
    ok = 1;

done:
    EVP_PKEY_free(b);
    EVP_PKEY_free(a);
    OPENSSL_INIT_free(settings);
    return ok;
}

/* 1 after printing the key's gettable parameter names; 0 on failure. */
static int key_gettable(const char *pem_path, const char *cnf_path)
{
    OPENSSL_INIT_SETTINGS *settings = OPENSSL_INIT_new();
    EVP_PKEY *pkey = NULL;
    const OSSL_PARAM *t, *table = NULL;
    const char *sep = " ";
    int ok = 0;

    if (settings == NULL)
        return 0;
    /* The config path rides on the command line so the pytest driver needs no env. */
    OPENSSL_INIT_set_config_filename(settings, cnf_path);
    if (OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, settings) != 1)
        goto done;
    if ((pkey = load_key(pem_path)) == NULL
        || (table = EVP_PKEY_gettable_params(pkey)) == NULL)
        goto done;
    printf("gettable");
    for (t = table; t->key != NULL; t++) {
        printf("%s%s", sep, t->key);
        sep = " ";
    }
    printf("\n");
    ok = 1;

done:
    EVP_PKEY_free(pkey);
    OPENSSL_INIT_free(settings);
    return ok;
}

int main(int argc, char **argv)
{
    int ok;

    if (argc == 4 && strcmp(argv[1], "store-roundtrip") == 0)
        ok = store_roundtrip(argv[2], argv[3]);
    else if (argc == 4 && strcmp(argv[1], "dup-key") == 0)
        ok = dup_key(argv[2], argv[3]);
    else if (argc == 4 && strcmp(argv[1], "dup-guard") == 0)
        ok = dup_guard(argv[2], argv[3]);
    else if (argc == 3 && strcmp(argv[1], "der-cap") == 0)
        ok = der_cap(argv[2]);
    else if (argc == 5 && strcmp(argv[1], "sigint-saltlen") == 0)
        return sigint_saltlen(argv[2], argv[3], argv[4]);
    else if (argc == 4 && strcmp(argv[1], "sig-algid-smallbuf") == 0)
        return sig_algid_smallbuf(argv[2], argv[3]);
    else if (argc == 4 && strcmp(argv[1], "sigchld-echild") == 0)
        ok = sigchld_echild(argv[2], argv[3]);
    else if (argc == 3 && strcmp(argv[1], "dup-sigctx") == 0)
        ok = dup_sigctx(argv[2]);
    else if (argc == 3 && strcmp(argv[1], "small-sigbuf") == 0)
        ok = small_sigbuf(argv[2]);
    else if (argc == 3 && strcmp(argv[1], "sig-getparams") == 0)
        ok = sig_getparams(argv[2]);
    else if (argc == 3 && strcmp(argv[1], "tbs-over-cap") == 0)
        ok = tbs_over_cap(argv[2]);
    else if (argc == 3 && strcmp(argv[1], "tbs-oneshot-over-cap") == 0)
        ok = tbs_oneshot_over_cap(argv[2]);
    else if (argc == 3 && strcmp(argv[1], "sig-defaults") == 0)
        ok = sig_defaults(argv[2]);
    else if (argc == 5 && strcmp(argv[1], "sigset-digest") == 0)
        return sigset_digest(argv[2], argv[3], argv[4]);
    else if (argc == 5 && strcmp(argv[1], "sigset-pad") == 0)
        return sigset_pad(argv[2], argv[3], argv[4]);
    else if (argc == 5 && strcmp(argv[1], "key-eq") == 0)
        ok = key_eq(argv[2], argv[3], argv[4]);
    else if (argc == 4 && strcmp(argv[1], "key-gettable") == 0)
        ok = key_gettable(argv[2], argv[3]);
    else {
        fprintf(stderr, "usage: probe (store-roundtrip|dup-key|dup-guard|sigchld-echild) <ref.pem> <cnf>\n"
                        "       probe der-cap <cnf>\n"
                        "       probe sigint-saltlen <int-value> <ref.pem> <cnf>\n"
                        "       probe sig-algid-smallbuf <ref.pem> <cnf>\n"
                        "       probe (sigset-digest|sigset-pad) <value> <ref.pem> <cnf>\n"
                        "       probe key-eq <refA.pem> <refB.pem> <cnf>\n"
                        "       probe key-gettable <ref.pem> <cnf>\n"
                        "       probe (dup-sigctx|small-sigbuf|sig-getparams|tbs-over-cap) <ref.pem>\n"
                        "       probe (tbs-oneshot-over-cap|sig-defaults) <ref.pem>\n"
                        "           # OPENSSL_CONF from the environment\n");
        return 2;
    }
    if (!ok)
        ERR_print_errors_fp(stderr);
    return ok ? 0 : 1;
}
