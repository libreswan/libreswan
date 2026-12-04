# this should succeed
swanctl --initiate --child san --loglevel 1 | grep -v libcurl
echo "done"
