# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
project('laavat-openssl-provider', 'c',
  version: '0.1.0',
  license: 'MIT',
  meson_version: '>=0.60',
  default_options: ['c_std=c11', 'warning_level=3', 'werror=true', 'b_pie=true'])

libcrypto = dependency('libcrypto', version: '>=3.0')

cc = meson.get_compiler('c')

# Hardening for optimized builds. _FORTIFY_SOURCE needs __OPTIMIZE__,
# which level '0' (-O0) and 'plain' (no -O flag) do not define (glibc
# would warn and werror would fail the build), so only those levels skip
# it; -Og ('g') does define it. A caller- or toolchain-supplied
# _FORTIFY_SOURCE is kept as is and level 2 is only the fallback, since
# a conflicting second -D for the same macro fails the build under -Werror.
if get_option('optimization') != '0'
  add_project_arguments('-fstack-protector-strong', language: 'c')
  add_project_link_arguments('-Wl,-z,relro', '-Wl,-z,now', language: 'c')
  if get_option('optimization') in ['1', '2', '3', 's', 'g']
    if cc.get_define('_FORTIFY_SOURCE') == ''
      add_project_arguments('-D_FORTIFY_SOURCE=2', language: 'c')
    endif
  endif
endif

laavat = shared_module('laavat',
  'src/provider.c', 'src/keyref.c', 'src/decoder.c', 'src/keymgmt.c',
  'src/settings.c', 'src/remote.c', 'src/signature.c',
  c_args: ['-D_POSIX_C_SOURCE=200809L', '-DLV_VERSION="@0@"'.format(meson.project_version())],
  dependencies: libcrypto,
  name_prefix: '',
  gnu_symbol_visibility: 'hidden',
  install: true,
  install_dir: libcrypto.get_variable(pkgconfig: 'modulesdir'))

# Test helper: many signatures in one process (not installed).
sign_many = executable('sign-many', 'tests/sign_many.c',
  dependencies: libcrypto,
  install: false)

# Test helper: shared C probe, one subcommand per check (not installed).
probe = executable('probe', 'tests/probe.c',
  dependencies: libcrypto,
  install: false)

python = find_program(get_option('python'))
test('pytest', python,
  args: ['-m', 'pytest', '-v', '-rA', '-p', 'no:cacheprovider',
         meson.current_source_dir() / 'tests'],
  env: {
    'LAAVAT_PROVIDER_MODULE': laavat.full_path(),
    'LAAVAT_TEST_BUILD_DIR': meson.current_build_dir(),
    'LAAVAT_SIGN_MANY': sign_many.full_path(),
    'LAAVAT_PROBE': probe.full_path(),
    'LAAVAT_EXPECTED_VERSION': meson.project_version(),
  },
  depends: [laavat, sign_many, probe],
  workdir: meson.current_build_dir(),
  timeout: 1200)
