strongswan up rw-eap
../../guestbin/wait-for.sh --match '#1: EAP Authentication failed' -- cat OUTPUT/east.pluto.log
../../guestbin/wait-for.sh --match '#1: .* AUTHENTICATION_FAILED' -- cat OUTPUT/east.pluto.log
echo done
