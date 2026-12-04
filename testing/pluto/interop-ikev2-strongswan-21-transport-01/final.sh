if [ -f /var/run/charon.pid -o -f /var/run/strongswan/charon.pid ]; then swanctl --list-sas ; fi
ipsec _kernel state
ipsec _kernel policy
