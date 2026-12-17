ipsec up northnet-eastnet-nonat # sanitize-retransmits
../../guestbin/wait-for.sh --match '#2: IPsec SA established' -- cat OUTPUT/east.pluto.log
../../guestbin/ping-once.sh --up -I 198.18.66.254 192.0.2.254
ipsec trafficstatus
echo done
