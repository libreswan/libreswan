#!/bin/sh

# Configure a guest's test namespace, for libreswan
#
# Copyright (C) 2026 Andrew Cagney
#
# This program is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 2 of the License, or (at your
# option) any later version.  See <https://www.gnu.org/licenses/gpl2.txt>.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
# for more details.

set -eu

if test $# -ne 2 ; then
    ERROR "Usage: $0 host test"
fi

host=$1
test=$2

echo host="${host}" test="${test}"

testingdir=$(realpath $(dirname $0)/..)
testdir="${testingdir}"/pluto/"${test}"
nsdir="${testdir}"/NS/"${host}"

ERROR() {
    echo "$@" 1>&2
    exit 1
}

RUN() {
    echo + "$@"
    "$@"
}

BIND() {
    local src=$1
    local dst=$2
    RUN umount "${dst}" || true
    RUN mount --bind "${src}" "${dst}"
}

# note the difference, RM bind empties ${src}

RM_BIND() {
    local src=${nsdir}/$1
    local dst=$2
    RUN umount "${dst}" || true
    RUN mkdir -p "${src}"
    RUN mkdir -p "${dst}"
    RUN rm -rf "${src}"/*
    RUN mount --bind "${src}" "${dst}"
}

RUN mkdir -p "${nsdir}"

# BIND "${testingdir}" /testing
# BIND "${nsdir}"/etc.ipsec.d /etc/ipsec.d
# BIND "${nsdir}"/tmp /tmp

# run with empty /tmp, not the host /tmp
RUN mount -t tmpfs -o mode=1777 tmpfs /tmp

# empty and bind, swan-prep will fill them

# give the guest its own /run so daemons (charon on Debian/Ubuntu uses
# /run/charon.{pid,vici,ctl}) do not leak between guests or onto the
# host; this needs to come before the binds below that live in /run
# /etc/resolv.conf is, on Debian/Ubuntu, a symlink into /run (so
# swan-prep's bind of a file over it needs the target to exist)
resolv=$(readlink -m /etc/resolv.conf)
RM_BIND run /run
case "${resolv}" in
    /run/* )
	RUN mkdir -p "$(dirname "${resolv}")"
	RUN touch "${resolv}"
	;;
esac

RM_BIND run.nsd /run/nsd
RM_BIND etc.strongswan /etc/strongswan
RM_BIND nss /var/lib/ipsec/nss
RM_BIND softhsm /var/lib/softhsm/tokens

# bind and rebuild OCSPD's directory
RM_BIND etc.ocspd /etc/ocspd
mkdir -p /etc/ocspd/private
mkdir -p /etc/ocspd/certs
mkdir -p /etc/ocspd/crls
