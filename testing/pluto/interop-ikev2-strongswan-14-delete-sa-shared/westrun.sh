swanctl --initiate --child westnet-eastnet-ikev2 --loglevel 1
swanctl --initiate --child westnet-eastnet2-ikev2 --loglevel 1
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
swanctl --terminate --child westnet-eastnet-ikev2 --loglevel 1
sleep 1
swanctl --terminate --child westnet-eastnet2-ikev2 --loglevel 1
sleep 3
echo done
