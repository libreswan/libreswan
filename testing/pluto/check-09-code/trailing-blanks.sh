#!/bin/sh

{
    find $1 \
	 -name 'external' -prune -o \
	 -name 'OBJ*' -prune -o \
	 -type f -name '*.[ch]' -print
} | {
    xargs grep -H -n '[ 	]$'
}

