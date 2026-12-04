/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Laavat Oy */
#ifndef LAAVAT_SETTINGS_H
#define LAAVAT_SETTINGS_H

#include <openssl/core.h>
#include <openssl/core_dispatch.h>

/* openssl.cnf values from the provider's section, NULL when unset. */
struct lv_settings {
    char *signing_tool, *signing_tool_config, *api_url, *token_file, *approver_token_file, *wait_timeout;
};

/* 1, or 0 when out of memory. */
int lv_settings_load(struct lv_settings *s, const OSSL_CORE_HANDLE *h,
                     OSSL_FUNC_core_get_params_fn *get_params);
void lv_settings_free(struct lv_settings *s);

/* Resolved per signature, environment over openssl.cnf; signing_tool defaults to "signing-tool" (PATH).
   An environment variable that is set but empty unsets the value. The strings are borrowed from
   the settings and the environment. */
struct lv_call {
    const char *signing_tool, *config, *api_url, *token_file, *approver_token_file, *wait_timeout,
               *name, *desc, *metadata;
};

/* 0 with *why (static text): both or neither of config/api_url; api_url without token_file;
   wait_timeout not 1-6 digits. */
int lv_call_resolve(const struct lv_settings *s, struct lv_call *c, const char **why);

#endif
