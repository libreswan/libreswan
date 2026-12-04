#!/bin/sh

# Provided nothing goes wrong, this script should have no output.
# That way, the sanitizers and the reference output don't have to deal
# with moving targets.

hostname=$(hostname)
pidfile=/run/strongswan/charon.pid

# avoid systemd so this works in namespaces
# /bin/systemctl start strongswan.service

start_charon()
{
    # fedora vs debian/ubuntu
    charon=/usr/libexec/strongswan/charon
    if test ! -x ${charon} ; then
	charon=/usr/lib/ipsec/charon
    fi
    mkdir -p $(dirname ${pidfile})
    ${charon} > OUTPUT/$(hostname).charon.log 2>&1 &
    pid=$!
    echo ${pid} > ${pidfile}

    # wait for it to come ready
    seconds=0
    while true ; do
	if swanctl --stats > /dev/null 2>&1 ; then
	    break
	fi
	if test ${seconds} -ge 10 ; then
	    echo charon-system did not start after ${seconds} seconds >/dev/stderr
	    exit 1
	fi
	seconds=$(expr ${seconds} + 1)
	sleep 1
    done

    # mimic systemd
    swanctl --load-all --noprompt
}

start_charon
