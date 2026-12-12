west# rm -rf /tmp/source
west# git clone -q --depth=1 file:///source /tmp/source
west# ( cd /tmp/source ; bear -- make base CC=clang > /tmp/source.log 2>&1 ) || echo compile failed && false
west# ( cd /tmp/source ; .github/check-retval.py --clang-resource-dir="$(clang -print-resource-dir)" )
west# ./trailing-blanks.sh /tmp/source
