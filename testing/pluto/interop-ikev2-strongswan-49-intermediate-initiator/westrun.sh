# omit loglevel 1 since --rekey doesnt support it and leaks into
# the following --terminate cmd (but not always, eg nsrun vs kvm)
swanctl --initiate --child westnet-eastnet-ikev2
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254

swanctl --rekey --ike westnet-eastnet-ikev2
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254

swanctl --rekey --ike westnet-eastnet-ikev2
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
# sleep to avoid "terminate failed" on kvm
sleep 3
swanctl --terminate --ike westnet-eastnet-ikev2
echo done
