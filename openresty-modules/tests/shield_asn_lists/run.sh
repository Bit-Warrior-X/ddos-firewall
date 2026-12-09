#!/bin/sh
# resty.shield_asn_lists against the live Redis (test key) in a throwaway nginx built
# from Athens' binary. Run as root on an edge: sh run.sh -> "passes=N fails=0"
HERE=$(cd "$(dirname "$0")" && pwd)
LUA=$HERE/../../config/lua
T=/var/tmp/asntest
N=${ATHENS_NGINX:-/usr/local/share/dorian/athens/nginx/sbin/nginx}
rm -rf $T && mkdir -p $T/logs $T/resty
cp $HERE/nginx.conf $HERE/test.lua $T/ && cp $LUA/resty/shield_asn_lists.lua $T/resty/
chmod -R a+rX $T
$N -p $T -c nginx.conf || exit 1
sleep 0.5
curl -s http://127.0.0.1:18094/t
$N -p $T -c nginx.conf -s stop
grep -E "\[(error|alert|crit)\]" $T/logs/error.log | tail -3 || true
