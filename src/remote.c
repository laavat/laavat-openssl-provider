/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
/*
 * One signature, one signing-tool run:
 *
 *   <dir> = mkdtemp($TMPDIR/laavat-provider-XXXXXX), mode 0700
 *   <dir>/tbs.bin       the data to sign, mode 0600
 *   signing-tool ... -F <dir>/tbs.bin -O <dir>/signature.bin --state-dir <dir>/state
 *   <dir>/signature.bin the signature, read back
 *
 * The child gets our environment without OPENSSL_CONF and OPENSSL_MODULES
 * and with LAAVAT_PROVIDER_DEPTH=1, /dev/null as stdin, and its stdout goes
 * to our stderr
 * so that it never mixes with what the host tool writes to stdout. <dir> is
 * removed on every path, best-effort (see below).
 *
 * Cleanup is best-effort BY DESIGN: a verified signature is never failed over
 * tmp hygiene, since failing would send the caller back for another
 * human-approved signing request. Repeated failures CAN accumulate owner-only
 * 0700 tmpdirs, and the provider supplies NO tmpwatch guarantee for a
 * caller-configured TMPDIR. Eager unlinks and traversal are descriptor-anchored,
 * but lv_rm_tree reopens and removes the ROOT by pathname (O_NOFOLLOW guards
 * only the final component). This relies on a sticky parent TMPDIR with a
 * trusted owner and trusted ancestors, plus O_NOFOLLOW: the TMPDIR owner can
 * remove entries despite the sticky bit, so it must be trusted; cross-uid
 * attackers are stopped there, while a same-uid attacker gains nothing beyond
 * what direct unlink already allows. Past the LV_RM_PASSES * LV_RM_DEPTH
 * (256-level) traversal ceiling the remainder — and therefore the directory
 * itself — CAN survive. The deepest cleanup pass holds at most 257 directory
 * descriptors including the root.
 */
#include "remote.h"
#include "keyref.h"
#include "provider.h"
#include "settings.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

extern char **environ;

#define LV_DIR_PREFIX "laavat-provider-"
#define LV_ARGV_MAX 48
#define LV_RM_DEPTH 16 /* how deep signing-tool's state directory may nest */
#define LV_RM_PASSES 16 /* cleanup passes, each one LV_RM_DEPTH levels deeper */

static const char *lv_strerror(int err, char *buf, size_t len)
{
    /* Defensive: strerror_r fails only for unknown errnums, which the kernel
       and libc never produce for the calls using this helper. */
    if (strerror_r(err, buf, len) != 0)
        snprintf(buf, len, "error %d", err); /* GCOV_EXCL_LINE */
    return buf;
}

/* 1 if path names a readable regular file (following symlinks), else 0. */
static int lv_is_readable_file(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, R_OK) == 0;
}

/* OPENSSL_malloc'd a + b, or NULL. */
static char *lv_concat(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    char *s = OPENSSL_malloc(la + lb + 1);

    if (s != NULL) {
        memcpy(s, a, la);
        memcpy(s + la, b, lb + 1);
    }
    return s;
}

/* Removes everything below the directory open on dfd, never following symlinks; closes dfd. */
static void lv_rm_below(int dfd, int depth)
{
    DIR *d = fdopendir(dfd);
    struct dirent *e;

    if (d == NULL) {
        close(dfd); /* GCOV_EXCL_LINE: resource exhaustion (fdopendir failed) */
        return; /* GCOV_EXCL_LINE: resource exhaustion (fdopendir failed) */
    }
    while ((e = readdir(d)) != NULL) {
        int sub;

        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (unlinkat(dirfd(d), e->d_name, 0) == 0 || (errno != EISDIR && errno != EPERM))
            continue;
        if (depth > 0
            && (sub = openat(dirfd(d), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) >= 0)
            lv_rm_below(sub, depth - 1);
        unlinkat(dirfd(d), e->d_name, AT_REMOVEDIR);
    }
    closedir(d);
}

static void lv_rm_tree(const char *dir)
{
    /* Each pass re-opens dir and reaches LV_RM_DEPTH levels deeper than the
       last one, up to LV_RM_PASSES * LV_RM_DEPTH; the rmdir stops the loop as
       soon as nothing is left. */
    for (int pass = 0; pass < LV_RM_PASSES; pass++) {
        int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

        if (fd >= 0)
            lv_rm_below(fd, LV_RM_DEPTH * (pass + 1));
        if (rmdir(dir) == 0)
            return;
    }
    rmdir(dir);
}

static int lv_write_file(const char *path, const unsigned char *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    int saved;

    /* The directory was just created, so the open fails only on ENOSPC/EMFILE. */
    if (fd < 0)
        return 0; /* GCOV_EXCL_LINE */
    while (len > 0) {
        ssize_t n = write(fd, data, len);

        if (n < 0 && errno == EINTR)
            continue; /* GCOV_EXCL_LINE: signal timing, not schedulable in tests */
        if (n <= 0) {
            /* GCOV_EXCL_START: write fails only on ENOSPC/EIO */
            saved = n < 0 ? errno : EIO;
            close(fd);
            errno = saved;
            return 0;
            /* GCOV_EXCL_STOP */
        }
        data += n;
        len -= (size_t)n;
    }
    return close(fd) == 0;
}

/* The parent's environment without OPENSSL_CONF, OPENSSL_MODULES and
   LAAVAT_PROVIDER_DEPTH, plus LAAVAT_PROVIDER_DEPTH=1. The array is
   OPENSSL_malloc'd; its strings are borrowed. OPENSSL_MODULES is scrubbed
   because the parent's module override can point the child's libcrypto at
   an incompatible provider directory; a signer that needs its own module
   directory sets it in its own launcher. */
static char **lv_child_env(void)
{
    static char depth[] = "LAAVAT_PROVIDER_DEPTH=1";
    size_t n = 0, k = 0;
    char **env, **e;

    for (e = environ; e != NULL && *e != NULL; e++)
        n++;
    if ((env = OPENSSL_malloc((n + 2) * sizeof(*env))) == NULL)
        return NULL; /* GCOV_EXCL_LINE: out of memory */
    for (e = environ; e != NULL && *e != NULL; e++) {
        if (strncmp(*e, "OPENSSL_CONF=", 13) == 0 || strncmp(*e, "OPENSSL_MODULES=", 16) == 0
            || strncmp(*e, "LAAVAT_PROVIDER_DEPTH=", 22) == 0)
            continue;
        env[k++] = *e;
    }
    env[k++] = depth;
    env[k] = NULL;
    return env;
}

/* Runs argv[0] and waits for it. 1 when it exited 0, else 0 after lv_error(). */
static int lv_run(const struct lv_provctx *pc, char *const argv[])
{
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    sigset_t all, none;
    char **env = NULL, err[128];
    pid_t pid;
    int rc, status = 0, ok = 0, have_fa = 0, have_attr = 0;

    if ((env = lv_child_env()) == NULL) {
        lv_error(pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: out of memory */
        goto done; /* GCOV_EXCL_LINE: out of memory */
    }
    if ((rc = posix_spawn_file_actions_init(&fa)) != 0)
        goto spawn_failed; /* GCOV_EXCL_LINE: out of memory */
    have_fa = 1;
    if ((rc = posix_spawnattr_init(&attr)) != 0)
        goto spawn_failed; /* GCOV_EXCL_LINE: out of memory */
    have_attr = 1;
    /* stdin from /dev/null, stdout to stderr; signal dispositions and mask as in a fresh process. */
    sigfillset(&all);
    sigemptyset(&none);
    if ((rc = posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)) != 0
        || (rc = posix_spawn_file_actions_adddup2(&fa, 2, 1)) != 0
        || (rc = posix_spawnattr_setsigdefault(&attr, &all)) != 0
        || (rc = posix_spawnattr_setsigmask(&attr, &none)) != 0
        || (rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK)) != 0)
        goto spawn_failed; /* GCOV_EXCL_LINE: out of memory */
    if (strchr(argv[0], '/') != NULL)
        rc = posix_spawn(&pid, argv[0], &fa, &attr, argv, env);
    else
        rc = posix_spawnp(&pid, argv[0], &fa, &attr, argv, env);
    if (rc != 0)
        goto spawn_failed;

    /* With options=0 only EINTR and ECHILD can occur: EINTR loops, and ECHILD
       means the child was already reaped (the application reaps its own
       children, e.g. SA_NOCLDWAIT or SIGCHLD set to SIG_IGN), so nothing is
       alive to leak and reporting the ended child is accurate. */
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR)
            continue; /* GCOV_EXCL_LINE: signal timing, not schedulable in tests */
        if (errno == ECHILD) {
            lv_error(pc, LV_R_SIGNING_TOOL, "signing-tool ended while waiting");
            goto done;
        }
        /* GCOV_EXCL_START: unreachable, waitpid with options=0 yields only EINTR/ECHILD */
        lv_error(pc, LV_R_SIGNING_TOOL, "cannot wait for signing-tool %s: %s", argv[0],
                 lv_strerror(errno, err, sizeof(err)));
        goto done;
        /* GCOV_EXCL_STOP */
    }
    if (WIFSIGNALED(status))
        lv_error(pc, LV_R_SIGNING_TOOL, "signing-tool was killed by signal %d", WTERMSIG(status));
    else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        lv_error(pc, LV_R_SIGNING_TOOL, "signing-tool exited with status %d",
                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    else
        ok = 1;
    goto done;

spawn_failed:
    lv_error(pc, LV_R_SIGNING_TOOL, "cannot run signing-tool %s: %s", argv[0],
             lv_strerror(rc, err, sizeof(err)));
done:
    if (have_attr)
        posix_spawnattr_destroy(&attr);
    if (have_fa)
        posix_spawn_file_actions_destroy(&fa);
    OPENSSL_free(env);
    return ok;
}

/* Reads the signature signing-tool wrote: exactly max bytes when exact is set (RSA, RFC 8017),
   else 1..max bytes. 1, or 0 after lv_error(). */
static int lv_read_signature(const struct lv_provctx *pc, const char *path, size_t max, int exact,
                             unsigned char **sig, size_t *siglen)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    unsigned char *buf = NULL;
    struct stat st;
    size_t len, got = 0;
    char err[128];

    if (fd < 0) {
        if (errno == ENOENT)
            lv_error(pc, LV_R_SIGNING_TOOL, "signing-tool wrote no signature");
        else
            lv_error(pc, LV_R_SIGNING_TOOL, "cannot read the signature from signing-tool: %s",
                     lv_strerror(errno, err, sizeof(err)));
        return 0;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        lv_error(pc, LV_R_SIGNING_TOOL, "signing-tool wrote no signature file");
        goto fail;
    }
    if (st.st_size == 0) {
        lv_error(pc, LV_R_SIGNING_TOOL, "signing-tool wrote no signature");
        goto fail;
    }
    if (exact && (unsigned long long)st.st_size != max) {
        lv_error(pc, LV_R_BAD_SIGNATURE, "signing-tool wrote an RSA signature of %lld bytes; %zu expected",
                 (long long)st.st_size, max);
        goto fail;
    }
    if ((unsigned long long)st.st_size > max) {
        lv_error(pc, LV_R_BAD_SIGNATURE, "signing-tool wrote a signature of %lld bytes; at most %zu expected",
                 (long long)st.st_size, max);
        goto fail;
    }
    len = (size_t)st.st_size;
    if ((buf = OPENSSL_malloc(len)) == NULL) {
        lv_error(pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: out of memory */
        goto fail; /* GCOV_EXCL_LINE: out of memory */
    }
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);

        if (n < 0 && errno == EINTR)
            continue; /* GCOV_EXCL_LINE: signal timing, not schedulable in tests */
        if (n <= 0) {
            /* GCOV_EXCL_START: the file is stable (child exited), so this is I/O-error-only */
            lv_error(pc, LV_R_SIGNING_TOOL, "cannot read the signature from signing-tool");
            goto fail;
            /* GCOV_EXCL_STOP */
        }
        got += (size_t)n;
    }
    close(fd);
    *sig = buf;
    *siglen = len;
    return 1;

fail:
    OPENSSL_free(buf);
    close(fd);
    return 0;
}

int lv_remote_sign(const struct lv_provctx *pc, const struct lv_key *key, const char *hash,
                   int pss_saltlen, const unsigned char *tbs, size_t tbslen,
                   unsigned char **sig, size_t *siglen)
{
    struct lv_call call;
    const char *why = NULL, *tmp;
    char *dir = NULL, *tbs_path = NULL, *sig_path = NULL, *state_path = NULL;
    char *token = NULL, *approver = NULL, saltlen[16], err[128];
    char *argv[LV_ARGV_MAX];
    int n = 0, ok = 0, dirfd = -1, max = EVP_PKEY_get_size(key->pub);

/* Worst case 35 arguments plus the NULL terminator against LV_ARGV_MAX 48:
   tool(1) + connection(5: -c -a URL -t @tok) + command(3) + ids(4) +
   files(6) + hash(2) + PSS(4) + approver(2) + timeout(2) + name(2) +
   desc(2) + metadata(2). The bound only fires if a future option pushes past
   the cap; it fails closed instead of overflowing argv. */
#define ARG(s)                                                              \
    do {                                                                    \
        if (n >= LV_ARGV_MAX - 1) {                                         \
            lv_error(pc, LV_R_INTERNAL, "too many signing-tool arguments"); \
            goto done;                                                      \
        }                                                                   \
        argv[n++] = (char *)(s);                                             \
    } while (0)

    *sig = NULL;
    *siglen = 0;
    if (!lv_call_resolve(&pc->settings, &call, &why)) {
        lv_error(pc, LV_R_SETTINGS, "%s", why);
        return 0;
    }
    if (max <= 0) {
        /* GCOV_EXCL_START: pub is a validated key; its size cannot fail */
        lv_error(pc, LV_R_INTERNAL, "cannot get the signature size of the key");
        return 0;
        /* GCOV_EXCL_STOP */
    }
    /* The paths are not echoed: a token pasted where its file belongs must not reach a log. */
    if (call.token_file != NULL && !lv_is_readable_file(call.token_file)) {
        lv_error(pc, LV_R_SETTINGS, "token-file is not a readable file");
        return 0;
    }
    if (call.approver_token_file != NULL && !lv_is_readable_file(call.approver_token_file)) {
        lv_error(pc, LV_R_SETTINGS, "approver-token-file is not a readable file");
        return 0;
    }
    if ((tmp = getenv("TMPDIR")) == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    if ((dir = OPENSSL_malloc(strlen(tmp) + sizeof("/" LV_DIR_PREFIX "XXXXXX"))) == NULL)
        goto oom; /* GCOV_EXCL_LINE: out of memory */
    strcpy(dir, tmp);
    strcat(dir, "/" LV_DIR_PREFIX "XXXXXX");
    if (mkdtemp(dir) == NULL) {
        lv_error(pc, LV_R_SIGNING_TOOL, "cannot create a directory in %s: %s", tmp,
                 lv_strerror(errno, err, sizeof(err)));
        OPENSSL_free(dir);
        return 0;
    }
    if ((tbs_path = lv_concat(dir, "/tbs.bin")) == NULL
        || (sig_path = lv_concat(dir, "/signature.bin")) == NULL
        || (state_path = lv_concat(dir, "/state")) == NULL
        || (call.token_file != NULL && (token = lv_concat("@", call.token_file)) == NULL)
        || (call.approver_token_file != NULL && (approver = lv_concat("@", call.approver_token_file)) == NULL))
        goto oom; /* GCOV_EXCL_LINE: out of memory */
    if (!lv_write_file(tbs_path, tbs, tbslen)) {
        /* GCOV_EXCL_START: only via the excluded write failures above */
        lv_error(pc, LV_R_SIGNING_TOOL, "cannot write %s: %s", tbs_path,
                 lv_strerror(errno, err, sizeof(err)));
        goto done;
        /* GCOV_EXCL_STOP */
    }

    ARG(call.signing_tool);
    if (call.config != NULL) {
        ARG("-n");
        ARG(call.config);
        if (token != NULL) {
            ARG("-t");
            ARG(token);
        }
    } else {
        ARG("-c");
        ARG("-a");
        ARG(call.api_url);
        ARG("-t");
        ARG(token);
    }
    ARG("imagesigning");
    ARG("envelope");
    ARG("signature");
    ARG("-P");
    ARG(key->product_id);
    ARG("--operid");
    ARG(key->operation_id);
    ARG("-F");
    ARG(tbs_path);
    ARG("-O");
    ARG(sig_path);
    ARG("--state-dir");
    ARG(state_path);
    ARG("--hash");
    ARG(hash);
    if (pss_saltlen >= 0) {
        snprintf(saltlen, sizeof(saltlen), "%d", pss_saltlen);
        ARG("--padding");
        ARG("PSS");
        ARG("--salt-length");
        ARG(saltlen);
    }
    if (approver != NULL) {
        ARG("--approver-token");
        ARG(approver);
    }
    if (call.wait_timeout != NULL) {
        ARG("--wait-timeout");
        ARG(call.wait_timeout);
    }
    if (call.name != NULL) {
        ARG("-N");
        ARG(call.name);
    }
    if (call.desc != NULL) {
        ARG("-D");
        ARG(call.desc);
    }
    if (call.metadata != NULL) {
        ARG("--metadata");
        ARG(call.metadata);
    }
    argv[n] = NULL;
#undef ARG

    ok = lv_run(pc, argv);
    if (ok)
        ok = lv_read_signature(pc, sig_path, (size_t)max, key->type == EVP_PKEY_RSA, sig, siglen);
    if (ok) {
        /* Best-effort early hygiene: pathname unlinks would follow a
           same-uid symlink swap of dir mid-run (TOCTOU), so unlink relative
           to a NOFOLLOW descriptor instead; fd-anchored operations pin the
           directory itself and are immune to post-open swaps. The descriptor
           opens lazily here, after the signing-tool run and the signature
           read, so it never steals a descriptor slot from them; if this open
           fails the eager unlinks are silently skipped. lv_rm_tree below is
           the real cleanup. Nothing reads these afterwards. */
        dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dirfd >= 0) {
            unlinkat(dirfd, "tbs.bin", 0);
            unlinkat(dirfd, "signature.bin", 0);
        }
    }
    goto done;

oom: /* GCOV_EXCL_LINE: OOM-only predecessors */
    lv_error(pc, LV_R_INTERNAL, "out of memory"); /* GCOV_EXCL_LINE: OOM-only predecessors */
done:
    if (dirfd >= 0)
        close(dirfd);
    if (dir != NULL)
        lv_rm_tree(dir);
    OPENSSL_free(dir);
    OPENSSL_free(tbs_path);
    OPENSSL_free(sig_path);
    OPENSSL_free(state_path);
    OPENSSL_free(token);
    OPENSSL_free(approver);
    return ok;
}
