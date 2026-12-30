# west rejects the range, east runs updown unroute
ipsec up east # sanitize-retransmits
# PLUTO_PEER_CLIENT is a range so there is no PLUTO_PEER_CLIENT_MASK
grep -E '^PLUTO_(VERB|MY_CLIENT|PEER_CLIENT)' /tmp/updown.env | sort
# delete the IKE SA so that west starts from scratch
ipsec down east
