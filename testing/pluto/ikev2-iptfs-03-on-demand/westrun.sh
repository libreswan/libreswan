ipsec route ipv4-psk-ikev2

# ping will get eaten
../../guestbin/ping-once.sh --fire-and-forget -I 192.1.2.45 192.1.2.23
../../guestbin/wait-for-pluto.sh --match '#2: initiator established Child SA'

ipsec _kernel state | grep iptfs
ip xfrm pol |grep iptfs
../../guestbin/ping-once.sh --up -I 192.1.2.45 192.1.2.23

echo done
