ipsec up eastnet-any # sanitize-retransmits
../../guestbin/ping-once.sh --up -I 100.64.13.2 192.0.2.254
ipsec trafficstatus
# check to see if our resolv.conf got updated
cat /etc/resolv.conf
# confirm resolv.conf is restored on down
ipsec down eastnet-any # sanitise-retransmits
cat /etc/resolv.conf
echo done
