/testing/guestbin/swan-prep --46
cp ../../guestbin/updown.sh /tmp
chmod a+x /tmp/updown.sh
ipsec start
../../guestbin/wait-until-pluto-started
ipsec whack --impair revival
ipsec add east
echo "initdone"
