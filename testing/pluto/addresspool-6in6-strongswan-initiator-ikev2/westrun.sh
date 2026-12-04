swanctl --initiate --child rw-eastnet-ipv6 --loglevel 1
../../guestbin/ping-once.sh --up -I 2001:db8:0:3:1::0 2001:db8:0:2::254
echo done
