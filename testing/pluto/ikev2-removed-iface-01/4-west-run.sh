ipsec up test1 # sanitize-retransmits
../../guestbin/ping-once.sh --up -I 192.1.3.2 192.1.3.1
ipsec trafficstatus
../../guestbin/ip.sh address add 192.1.3.3/24 dev eth3
ipsec listen
ipsec connectionstatus |grep "[.][.][.]"

ipsec up test2 # sanitize-retransmits
../../guestbin/ping-once.sh --up -I 192.1.3.3 192.1.3.1
ipsec trafficstatus
../../guestbin/ip.sh address del 192.1.3.3/24 dev eth3
ipsec listen
ipsec connectionstatus |grep "[.][.][.]"
