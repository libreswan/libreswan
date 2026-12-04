swanctl --initiate --child road-eastnet-ikev2 --loglevel 1
../../guestbin/ping-once.sh --up -I 192.0.4.254 192.0.2.254
echo done
