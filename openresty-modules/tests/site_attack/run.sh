#!/bin/sh
# Unit test for resty.site_attack in a throwaway nginx (Athens' binary and
# lualib), with a fake clock. Run as root on an edge from this directory:
#   sh run.sh   -> prints "passes=N fails=0"
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
LUA=$HERE/../../config/lua
T=/var/tmp/satest
N=${ATHENS_NGINX:-/usr/local/share/dorian/athens/nginx/sbin/nginx}
rm -rf $T && mkdir -p $T/logs $T/resty
cp $HERE/nginx.conf $HERE/test.lua $T/
cp $LUA/resty/site_attack.lua $LUA/resty/shield_decisions.lua $T/resty/
chmod -R a+rX $T
$N -p $T -c nginx.conf
sleep 0.5
curl -s -m 60 http://127.0.0.1:18089/t || true
$N -p $T -c nginx.conf -s stop
grep -E "\[error\]" $T/logs/error.log | tail -5 || true
