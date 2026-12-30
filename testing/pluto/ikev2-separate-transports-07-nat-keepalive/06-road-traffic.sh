ipsec whack --trafficstatus
grep 'NAT-keep-alive: scheduled for the ESP path' /tmp/pluto.log | sort -u
grep 'send NAT-KA for the ESP path' /tmp/pluto.log | sort -u
