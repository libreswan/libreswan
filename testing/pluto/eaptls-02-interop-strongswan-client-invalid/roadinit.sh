/testing/guestbin/swan-prep --userland strongswan

cp /testing/x509/pki/fake/mainca/road.end.cert /etc/strongswan/swanctl/x509/road.crt
cp /testing/x509/pki/fake/mainca/road.key      /etc/strongswan/swanctl/rsa/road.key
cp /testing/x509/pki/fake/mainca/root.cert     /etc/strongswan/swanctl/x509ca/mainca.crt

../../guestbin/strongswan-start.sh
echo "initdone"
