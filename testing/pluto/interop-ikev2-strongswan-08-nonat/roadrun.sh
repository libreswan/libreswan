swanctl --initiate --child road-eastnet-ikev2 --loglevel 1
: ==== cut ====
swanctl --list-sas
: ==== tuc ====
../../guestbin/ping-once.sh --up 192.0.2.254
echo done
