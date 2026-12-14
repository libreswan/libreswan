#!/bin/sh

hostname=$(hostname)

# cleanup

nssdir=$(ipsec addconn --configsetup=nssdir --config /dev/null)
rm -f ${nssdir}/*.db
rm -f ${nssdir}/pkcs11.txt

# fake cp -v as BSD and Linux print different output

cp_v()
{
    echo "${1} -> ${2}" 1>&2
    cp "${1}" "${2}"
}

# find/copy file, if it exists.

copy_to()
{
    local s="$1" ; shift
    local c="${hostname}.${s} ${s}"
    while test "$#" -gt 1 ; do
	c="${c} $1" ; shift
    done
    local d=$1 ; shift
    if test -d "${d}" ; then
	d="${d}/${s}"
    fi
    local f
    local t=""
    for f in ${c} ; do
	test ! -r "${f}" && continue
	if test -n "${t}" ; then
	    echo "duplicate ${d}: ${t} ${f}" 1>&2
	    exit 1
	fi
	t=${f}
	mkdir -p $(dirname ${d})
	cp_v "${f}" "${d}"
	chmod u=r,go= "${d}"
    done
}

# setup logging for DAEMON when FILE is present

log_if() {
    local daemon=$1 ; shift
    rm -f /tmp/${daemon}.log
    for file in "$@" ; do
	if test -r "${file}" ; then
	    ln -s $PWD/OUTPUT/${hostname}.${daemon}.log /tmp/${daemon}.log
	fi
    done
}

#
# Libreswan
#
# install stuff into ${etc}/ipsec.*
#

case $(uname) in
    Linux ) etc=/etc ;;
    *BSD ) etc=/usr/local/etc ;;
esac

rm -rf ${etc}/ipsec.d
mkdir ${etc}/ipsec.d

copy_to ipsec.conf    ${hostname}.conf    ${etc}
copy_to ipsec.secrets ${hostname}.secrets ${etc}

log_if pluto ${etc}/ipsec.conf

#
# IKED
#
# Install stuff into /etc/*.conf
#

copy_to iked.conf /etc

log_if iked /etc/iked.conf

#
# Racoon
#
# Install stuff into /etc/racoon/*
#

rm -rf /etc/racoon/*
copy_to racoon.conf /etc/racoon
copy_to psk.txt     /etc/racoon

log_if racoon /etc/racoon/racoon.conf

case $(uname) in
    *BSD ) stty -oxtabs ;;
esac

#
# Strongswan
#
# XXX: what about FreeBSD and /etc vs /usr/local/etc?

rm -rf /etc/strongswan/*

mkdir -p /etc/strongswan/swanctl/{,x509,x509ac,x509ca,x509ocsp,x509aa,x509crl,pubkey,private,rsa,ecdsa,pkcs8,pkcs12}
mkdir -p /etc/strongswan/ipsec.d/{,aacerts,ocspcerts,cacerts,private,certs}

copy_to strongswan.conf    /etc/strongswan
copy_to swanctl.conf       /etc/strongswan/swanctl

log_if charon /etc/strongswan/swanctl/swanctl.conf /etc/strongswan/strongswan.conf

#
# DNS
#

copy_to resolv.conf  /etc
copy_to unbound.conf /etc/unbound

#
# extra stuff
#

while test $# -gt 0 ; do
    case $1 in
	--hostkeys )
	    for f in /testing/baseconfigs/$(hostname)/etc/ipsec.d/* ; do
		b=$(basename $f)
		case $b in
		    *.db | pkcs11.txt )
			cp_v "${f}" "${nssdir}/${b}"
			;;
		esac
	    done
	    shift
	    ;;
	--x509 )
	    ipsec initnss
	    /testing/x509/import.sh real/mainca/$(hostname).p12
	    ;;
	--nokeys )
	    ipsec initnss
	    ;;
	* )
	    echo "option $1 ignored" 1>&2
	    shift
	    ;;
    esac
done
