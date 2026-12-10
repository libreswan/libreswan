#!/bin/sh

{
    awk '/^[a-z]/ { print $2, $3 ; }' ../TESTLIST
} | {
    while read test status ; do
	if test ! -d ../${test} ; then
	    echo ${test}: missing test directory ;
	    continue
	fi
	if test ! -r ../${test}/description.txt ; then
	    echo ${test}: missing test/description.txt ;
	    continue
	fi
	if test "${status}" != good ; then
	    STATUS=$(echo ${status} | tr '[a-z]' '[A-Z]')
	    if head -1 ../${test}/description.txt | grep -v "^${STATUS}:" > /dev/null ; then
		echo ${test}: missing ${STATUS} prefix in description.txt
		continue
	    fi
	fi
    done
}
