/testing/guestbin/swan-prep --nokeys

/testing/x509/import.sh real/mainmldsa65/`hostname`.p12

ipsec start
../../guestbin/wait-until-pluto-started
ipsec add east
ipsec whack --impair suppress_retransmits
echo "initdone"
