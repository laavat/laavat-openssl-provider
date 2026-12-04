#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Laavat Oy
# Install the build and test dependencies of one matrix entry. Used by
# ci/Containerfile, and by CI systems that start the entry's base image
# themselves (ci/run-entry.sh). The install branches on /etc/os-release ID.
# MESON_FROM_PIP=1 installs meson from pip, for bases whose distro meson
# predates meson.build's meson_version floor (bullseye ships 0.56), so setup
# fails on libcrypto, not on the build tool.
# Alpine omits valgrind: it is unreliable on musl, and the valgrind tests
# self-skip when the binary is missing. gcovr rides the apt branch only: the
# coverage job runs on trixie.
set -eu
. /etc/os-release
case "$ID" in
debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    # Bullseye is post-LTS: deb.debian.org still indexes it but the pool
    # 404s, so use the archive (Valid-Until long past).
    if [ "${VERSION_CODENAME:-}" = bullseye ]; then
        printf '%s\n' 'deb http://archive.debian.org/debian bullseye main' \
            'deb http://archive.debian.org/debian-security bullseye-security main' \
            > /etc/apt/sources.list
        printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99-archive
    fi
    apt-get update
    apt-get install -y --no-install-recommends build-essential ninja-build pkg-config \
        libssl-dev openssl python3 python3-pytest python3-cryptography python3-asn1crypto \
        u-boot-tools device-tree-compiler valgrind gcovr ${MESON_FROM_PIP:+python3-pip}
    if [ -n "${MESON_FROM_PIP:-}" ]; then
        pip3 install --no-cache-dir 'meson==1.11.2'
    else
        apt-get install -y --no-install-recommends meson
    fi
    rm -rf /var/lib/apt/lists/* ;;
fedora)
    dnf install -y gcc meson ninja-build pkgconf-pkg-config openssl-devel openssl \
        python3 python3-pytest python3-cryptography python3-asn1crypto \
        uboot-tools dtc valgrind
    dnf clean all ;;
alpine)
    apk add --no-cache build-base meson ninja pkgconf openssl-dev openssl python3 \
        py3-pytest py3-cryptography py3-asn1crypto u-boot-tools dtc ;;
*) echo "error: unsupported base OS: $ID" >&2; exit 1 ;;
esac
