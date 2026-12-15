/testing/guestbin/swan-prep --46 --hostkeys
ipsec start
../../guestbin/wait-until-pluto-started
ipsec add v6-tunnel-east-road
ipsec connectionstatus v6-tunnel-east-road
echo "initdone"
