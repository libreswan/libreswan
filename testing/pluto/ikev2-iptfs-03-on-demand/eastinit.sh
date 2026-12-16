/testing/guestbin/swan-prep
ipsec start
../../guestbin/wait-until-pluto-started
ipsec add ipv4-psk-ikev2
ipsec connectionstatus ipv4-psk-ikev2 | grep iptfs
ipsec whack --impair suppress-retransmits
echo "initdone"
