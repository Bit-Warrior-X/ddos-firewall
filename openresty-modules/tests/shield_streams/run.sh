#!/bin/sh
# resty.shield_streams: unit checks (fake clock) and live requests against a
# throwaway nginx built from Athens' binary. Run as root on an edge:
#   sh run.sh            -> "passes=N fails=0" and expected/actual codes
#   sh run.sh long       -> also the 75 s open-stream refresh check
HERE=$(cd "$(dirname "$0")" && pwd)
LUA=$HERE/../../config/lua
T=/var/tmp/sstest
N=${ATHENS_NGINX:-/usr/local/share/dorian/athens/nginx/sbin/nginx}
rm -rf $T && mkdir -p $T/logs $T/resty
cp $HERE/nginx.conf $HERE/test.lua $T/ && cp $LUA/resty/shield_streams.lua $T/resty/
chmod -R a+rX $T
$N -p $T -c nginx.conf || exit 1
sleep 0.5
U=http://127.0.0.1:18091
c() { curl -s -m 100 -o /dev/null -w "%{http_code}" "$U$1"; }
curl -s $U/t
( c "/live/u/p/1.ts?slow=2" > $T/a.out ) & sleep 0.3
echo "new stream while another is open, limit 1 (expect 000): $(c /live/u/p/2.ts)"
echo "same stream again (expect 200): $(c /live/u/p/1.ts)"
wait; sleep 0.3
echo "after the open one ended (expect 200): $(c /live/u/p/2.ts)"; sleep 0.3
echo "request ending after ngx.exec (expect 200): $(c '/live/u/p/3.ts?exec=1')"; sleep 0.3
echo "slot freed after the exec request (expect 200): $(c /live/u/p/4.ts)"; sleep 0.3
echo "HLS playlist (expect 200): $(c /live/u/p/5.m3u8)"
echo "other stream during the playlist lease (expect 000): $(c /live/u/p/6.ts)"
if [ "$1" = long ]; then
  sleep 16
  ( c "/live/u/p/1.ts?slow=75" > $T/a.out ) & sleep 70
  echo "new stream while a 75 s stream is open at 70 s (expect 000): $(c /live/u/p/2.ts)"
  wait
fi
$N -p $T -c nginx.conf -s stop
grep -E "\[(error|alert|crit)\]" $T/logs/error.log | tail -3 || true
