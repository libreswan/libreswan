swanctl --initiate --child westnet-eastnet-ikev1 --loglevel 1
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
# cannot use ipsec _kernel state
ipsec _kernel policy # for strongswan
ipsec _kernel state
ipsec _kernel policy
echo done
