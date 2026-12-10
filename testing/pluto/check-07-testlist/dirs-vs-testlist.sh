#/bin/sh

{
    ls -F1 ..
} | {
    sed -n -e 's;/;;p'
} | {
    while read test ; do
	status=$(awk '/^[a-z]/ { if ($2 == TEST) print $3 }' TEST=${test} ../TESTLIST)
	if test -z "${status}" ; then
	    echo ${test}: missing from TESTLIST
	    continue
	fi
	if test ! -r ../${test}/description.txt ; then
	    echo ${test}: description.txt is missing
	    continue
	fi
	if false && test ! -s ../${test}/description.txt ; then
	    echo ${test}: description.txt is empty
	    continue
	fi
	STATUS=$(sed -n -e '1 s/\(^[A-Z][A-Z]*\):.*/\1/p' ../${test}/description.txt)
	if test "${STATUS:-GOOD}" != "$(echo ${status} | tr '[a-z]' '[A-Z]')" ; then
	    echo ${test}: description.txt ${STATUS} does not match ../TESTLIST ${status}
	    continue
	fi
    done
}
