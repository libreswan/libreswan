swanctl --initiate --child client --loglevel 1 | grep -v resolv
../../guestbin/ping-once.sh --up -I 192.0.1.254 192.0.2.254
echo done
