ipsec whack --name road-eastnet-encapsulation=yes --initiate
../../guestbin/ping-once.sh --up 192.0.2.254
ipsec whack --trafficstatus
# confirm kernel is handling keepalive
grep "setting XFRM NAT keepalive interval" /tmp/pluto.log
echo done
