# bring up the tunnel
swanctl --initiate --child westnet-eastnet-ikev2 --loglevel 1
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
swanctl --list-sas
swanctl --rekey --child westnet-eastnet-ikev2
# seems that rekey does break-then-make and async in the background ?
sleep 3
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
echo done
