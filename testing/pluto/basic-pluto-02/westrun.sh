ipsec up westnet-all # sanitize-retransmits
../../guestbin/wait-for.sh --match '#2: IPsec SA established' -- cat OUTPUT/east.pluto.log

../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
ipsec trafficstatus
../../guestbin/ip-route.sh list

# testing re-orienting
ipsec replace westnet-all
ipsec connectionstatus westnet-all
echo done
