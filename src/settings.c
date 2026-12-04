/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#include "settings.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/params.h>

int lv_settings_load(struct lv_settings *s, const OSSL_CORE_HANDLE *h,
                     OSSL_FUNC_core_get_params_fn *get_params)
{
    struct { const char *name; char **dst; } keys[] = {
        { "signing-tool", &s->signing_tool },
        { "signing-tool-config", &s->signing_tool_config },
        { "api-url", &s->api_url },
        { "token-file", &s->token_file },
        { "approver-token-file", &s->approver_token_file },
        { "wait-timeout", &s->wait_timeout },
    };
    enum { N = sizeof(keys) / sizeof(keys[0]) };
    const char *values[N] = { NULL };
    OSSL_PARAM params[N + 1];
    size_t i;

    memset(s, 0, sizeof(*s));
    /* Defensive: libcrypto always supplies CORE_GET_PARAMS. */
    if (get_params == NULL)
        return 1; /* GCOV_EXCL_LINE */
    for (i = 0; i < N; i++)
        params[i] = OSSL_PARAM_construct_utf8_ptr(keys[i].name, (char **)&values[i], 0);
    params[N] = OSSL_PARAM_construct_end();
    /* Defensive: core_get_params succeeds (with NULL values) even without a
       provider section (a config-less load still succeeded). */
    if (!get_params(h, params))
        return 1; /* no settings */ /* GCOV_EXCL_LINE */
    for (i = 0; i < N; i++) {
        if (values[i] == NULL || values[i][0] == '\0')
            continue;
        if ((*keys[i].dst = OPENSSL_strdup(values[i])) == NULL) {
            lv_settings_free(s); /* GCOV_EXCL_LINE: out of memory */
            return 0; /* GCOV_EXCL_LINE: out of memory */
        }
    }
    return 1;
}

void lv_settings_free(struct lv_settings *s)
{
    /* Defensive NULL-guard: all callers pass live settings. */
    if (s == NULL)
        return; /* GCOV_EXCL_LINE */
    OPENSSL_free(s->signing_tool);
    OPENSSL_free(s->signing_tool_config);
    OPENSSL_free(s->api_url);
    OPENSSL_free(s->token_file);
    OPENSSL_free(s->approver_token_file);
    OPENSSL_free(s->wait_timeout);
    memset(s, 0, sizeof(*s));
}

/* The environment variable when set (empty meaning unset), else the openssl.cnf value. */
static const char *lv_pick(const char *env, const char *cnf)
{
    const char *v = getenv(env);

    if (v != NULL)
        return v[0] != '\0' ? v : NULL;
    return cnf;
}

static int lv_is_timeout(const char *v)
{
    size_t n = strlen(v), i;

    if (n < 1 || n > 6)
        return 0;
    for (i = 0; i < n; i++)
        if (v[i] < '0' || v[i] > '9')
            return 0;
    return 1;
}

int lv_call_resolve(const struct lv_settings *s, struct lv_call *c, const char **why)
{
    memset(c, 0, sizeof(*c));
    c->signing_tool = lv_pick("LAAVAT_SIGNING_TOOL", s->signing_tool);
    if (c->signing_tool == NULL)
        c->signing_tool = "signing-tool";
    c->config = lv_pick("LAAVAT_SIGNING_TOOL_CONFIG", s->signing_tool_config);
    c->api_url = lv_pick("LAAVAT_API_URL", s->api_url);
    c->token_file = lv_pick("LAAVAT_TOKEN_FILE", s->token_file);
    c->approver_token_file = lv_pick("LAAVAT_APPROVER_TOKEN_FILE", s->approver_token_file);
    c->wait_timeout = lv_pick("LAAVAT_SIGN_TIMEOUT", s->wait_timeout);
    c->name = lv_pick("LAAVAT_SIGN_NAME", NULL);
    c->desc = lv_pick("LAAVAT_SIGN_DESC", NULL);
    c->metadata = lv_pick("LAAVAT_SIGN_METADATA", NULL);

    if (c->config != NULL && c->api_url != NULL) {
        *why = "set signing-tool-config (LAAVAT_SIGNING_TOOL_CONFIG) or api-url (LAAVAT_API_URL), not both";
        return 0;
    }
    if (c->config == NULL && c->api_url == NULL) {
        *why = "set signing-tool-config (LAAVAT_SIGNING_TOOL_CONFIG) or api-url (LAAVAT_API_URL)";
        return 0;
    }
    if (c->api_url != NULL && c->token_file == NULL) {
        *why = "api-url (LAAVAT_API_URL) needs token-file (LAAVAT_TOKEN_FILE)";
        return 0;
    }
    if (c->wait_timeout != NULL && !lv_is_timeout(c->wait_timeout)) {
        *why = "wait-timeout (LAAVAT_SIGN_TIMEOUT) must be 1-6 digits (seconds)";
        return 0;
    }
    return 1;
}
