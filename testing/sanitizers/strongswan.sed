# Strongswan sanitizer

/ swanctl / b match-strongswan
/wait-for.sh.*charon.log/ b match-strongswan
b end-strongswan

:match-strongswan

  # print and read next line
  n
  /^[a-z]* #/ b end-strongswan

:next-strongswan

  # delete some lines

  /^  worker threads: .*$/ {
  	   N
	   s/^.*\n//
	   b next-strongswan
  }

  /^  loaded plugins: .*$/ {
  	   N
	   s/^.*\n//
	   b next-strongswan
  }

  /generating QUICK_MODE request [0-9]* \[ HASH \]/ {
  	   N
	   s/^.*\n//
	   b next-strongswan
  }

  s/Starting strongSwan .* IPsec/Starting strongSwan X.X.X IPsec/
  s/Status of IKE charon daemon (strongSwan .*):$/Status of IKE charon daemon (strongSwan VERSION):/
  s/ uptime: [0-9]* second[s]*, since .*$/ uptime: XXX second, since YYY/
  s/ uptime: [0-9]* minute[s]*, since .*$/ uptime: XXX minute, since YYY/
  s/ malloc: sbrk [0-9]*, mmap [0-9]*, used [0-9]*, free [0-9]*$/ malloc sbrk XXXXXX,mmap X, used XXXXXX, free XXXXX/g
  s/ ESTABLISHED [0-9]* second[s]* ago/ ESTABLISHED XXX second ago/

  s/ SPIs: [0-9a-f]*_i [0-9a-f]*_o/ SPIs: SPISPI_i SPISPI_o/
  # allow "1234_i*"
  s/ SPIs: [0-9a-f]*_i\(\**\) [0-9a-f]*_r\(\**\)/ SPIs: SPISPI_i\1 SPISPI_r\2/
  s/ SPIs [0-9a-f]*_i [0-9a-f]*_o/ SPIs SPISPI_i SPISPI_o/
  # allow "1234_i (nnn bytes) 1234_o"
  s/ SPIs [0-9a-f]*_i \(([^)]*)\) [0-9a-f]*_o/ SPIs SPISPI_i \1 SPISPI_o/
  s/ SPI [0-9a-f]*$/ SPI SPISPI/
  s/ CPIs: [0-9a-f]*_i [0-9a-f]*_o/ CPIs: CPI_i CPI_o/

  s/ [0-9]* bytes_\([io]\),/ XX bytes_\1,/g
  s/ [0-9]* bytes_\([io]\) ([0-9X]*s ago),/ XXX bytes_\1 (XXs ago),/g
  s/ [0-9]* bytes_\([io]\) ([0-9]* pkts\?, [0-9X]*s ago),/ XXX bytes_\1 (XX pkts, XXs ago),/g
  s/ rekeying in [0-9X]* minutes/ rekeying in XX minutes/g

  s/([0-9]* bytes)/(XXX bytes)/g

  s/QUICK_MODE request [0-9]* /QUICK_MODE request 0123456789 /
  s/QUICK_MODE response [0-9]* /QUICK_MODE response 0123456789 /

  s/maximum IKE_SA lifetime [0-9]*s/maximum IKE_SA lifetime XXXs/
  s/reauthentication already scheduled in [0-9]*s/reauthentication already scheduled in XXXs/
  s/received AUTH_LIFETIME of [0-9]*s/received AUTH_LIFETIME of XXXXs/
  s/rekeying in [0-9]* minutes/rekeying in XX minutes/
  s/scheduling reauthentication in [0-9]*s/scheduling reauthentication in XXXs/
  s/scheduling rekeying in [0-9]*s/scheduling rekeying in XXXs/
  s/server requested EAP_MD5 authentication.*$/server requested EAP_MD5 authentication XXX/
  s/server requested EAP_TLS authentication.*$/server requested EAP_TLS authentication (id 0xXX)/

  s/libcurl request failed \[[0-9]*\]:.*$/libcurl request failed [XX]: XXX/

  s/Failed to connect to nic.testing.libreswan.org port.*$/Failed to connect to nic.testing.libreswan.org XXX/

  # strip out our own changing vendor id
  s/received unknown vendor ID: 40:48.*/received unknown vendor ID: LIBRESWAN/

  # swanctl --list-sas
  #   westnet-eastnet-ikev2: #1, ESTABLISHED, IKEv2, 1a2b3c4d_i* 5e6f7a8b_r
  s/, IKEv\([12]\), [0-9a-f]*_i\(\**\) [0-9a-f]*_r\(\**\)/, IKEv\1, SPISPI_i\2 SPISPI_r\3/
  #   established 1s ago, rekeying in 13479s, reauth in 100s
  #   installed 1s ago, rekeying in 3452s, expires in 3959s
  s/\(established\|installed\) [0-9]*s ago/\1 XXXs ago/
  s/\(rekeying\|reauth\|expires\) in [0-9]*s/\1 in XXXs/g
  #   in  c570e7e2,     84 bytes,     1 packets,     0s ago
  /^ *\(in\|out\) /{
        s/^\( *\)\(in\|out\) *[0-9a-f/]*,/\1\2 SPISPI,/
        s/, *[0-9]* bytes,/, XXX bytes,/
        s/, *[0-9]* packets/, XX packets/
        s/, *[0-9]*s ago$/, XXs ago/
  }

  # 01[IKE] -> [IKE]
  s/^[0-9][0-9]*\(\[[A-Z][A-Z]*\]\)/\1/

b match-strongswan

:end-strongswan
