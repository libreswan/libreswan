# bring up connection with clones=3
ipsec auto --up westnet-eastnet
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
# expect IKE #1 + Initial Child SA + 3 Additional Child SAs
ipsec whack --trafficstatus
ipsec showstates
# wait for Additional SAs to be established
sleep 5
ipsec whack --trafficstatus
ipsec showstates
# rekey Initial Child SA
ipsec whack --rekey-child --name westnet-eastnet
sleep 5
# expect new Initial Child SA + 3 new Additional Child SAs
ipsec whack --trafficstatus
ipsec showstates
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
ipsec whack --trafficstatus
echo done
