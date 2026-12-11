ipsec up road-eastnet # sanitize-retransmits
# note this end should be 192.1.3.209
ipsec _kernel state
ipsec _kernel policy
../../guestbin/ping-once.sh --up -I 198.18.66.10 192.0.2.254
ipsec trafficstatus

# remove this end ip next one will take over

sleep 5

../../guestbin/ip-addr-show.sh
../../guestbin/ip-route.sh
../../guestbin/ip-route.sh show scope global | grep 192.1.3.254 && ip route del default via 192.1.3.254
../../guestbin/ip.sh address del 192.1.3.209/24 dev eth0 

# removed address and route

sleep 5
../../guestbin/ip-addr-show.sh
../../guestbin/ip-route.sh

# add new address and route

../../guestbin/ip.sh address show dev eth0 | grep 192.1.33.209 || ../../guestbin/ip.sh address add 192.1.33.209/24 dev eth0
../../guestbin/ip-route.sh show scope global | grep 192.1.33.254 || ip route add default via 192.1.33.254

# let libreswan detect change and do a MOBIKE update

sleep 10
../../guestbin/ping-once.sh --up -I 198.18.66.10 192.1.2.23
../../guestbin/ip-addr-show.sh
../../guestbin/ip-route.sh

# MOBIKE ping should work
# note this end should be 192.1.3.209
../../guestbin/ping-once.sh --up -I 198.18.66.10 192.1.2.23
echo done
