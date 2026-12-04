swanctl --initiate --child westnet-eastnet-ikev2 --loglevel 1
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
swanctl --initiate --child westnet-eastnet-ikev2b --loglevel 1
../../guestbin/ping-once.sh --up -I 192.0.100.254 192.0.200.254
echo done
echo done
