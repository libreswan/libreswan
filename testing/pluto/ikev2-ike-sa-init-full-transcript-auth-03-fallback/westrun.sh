ipsec up westnet-eastnet-ipv4-psk-ikev2
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
ipsec whack --trafficstatus
# confirm we sent the Notify
grep FULL_TRANSCRIPT /tmp/pluto.log
echo done
