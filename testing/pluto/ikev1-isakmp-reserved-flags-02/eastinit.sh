/testing/guestbin/swan-prep --hostkeys
ipsec start
../../guestbin/wait-until-pluto-started
ipsec whack --impair send_bogus_isakmp_flag
ipsec add westnet-eastnet
ipsec connectionstatus westnet-eastnet
echo "initdone"
