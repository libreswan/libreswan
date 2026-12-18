/testing/guestbin/swan-prep

valgrind --quiet $(ipsec -n _asn1check) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _authbycheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _dncheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _flagscheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _hunkcheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _jambufcheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _keyidcheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _timecheck) > /dev/null || echo failed
valgrind --quiet $(ipsec -n _ttodatacheck -r)

# Need to disable DNS tests; localhost is ok.
valgrind --quiet $(ipsec -n _ipcheck --dns=hosts-file) > /dev/null || echo failed

# Test seedbits and seeddev option handling
valgrind --quiet $(ipsec -n _seedbitscheck --seedbits 520 --seeddev /dev/urandom)
