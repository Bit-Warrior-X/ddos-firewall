# Checks core.feed_sync's Tor exit list against a live Redis on an edge, using
# the test key test:shield_tor and a stubbed fetch:
#   cd /tmp && python3.10 <repo>/api_parser/tests/tor_feed_check.py
# Prints "fails= 0" when all pass. Needs the installed Angelos config.
import sys, json
HERE = __import__("os").path.dirname(__import__("os").path.abspath(__file__))
sys.path.insert(0, HERE + "/..")
sys.path.insert(1, "/usr/local/share/dorian/angelos")
import importlib.util
from core.redis_client import RedisClient
spec = importlib.util.spec_from_file_location("fs", HERE + "/../core/feed_sync.py")
fs = importlib.util.module_from_spec(spec); spec.loader.exec_module(fs)
fs.TOR_EXITS_KEY = "test:shield_tor"
r = RedisClient.get_client(); K = fs.TOR_EXITS_KEY; r.delete(K)
fails = 0
def check(c, m):
    global fails
    if not c: fails += 1; print("FAIL", m)
good = "\n".join(f"10.1.{i // 250}.{i % 250 + 1}" for i in range(150))
body = {"v": good}
fs._fetch = lambda url, timeout=60: (body["v"] is not None, body["v"] if body["v"] is not None else "boom")
# 1) parse: v4 + v6 normalised, junk / comments / dupes skipped
ips = fs._parse_tor_exits("# c\n1.2.3.4\n1.2.3.4\n2001:DB8:0::1\nnot-an-ip\n\n300.1.1.1\n 5.6.7.8 extra\n")
check(ips == ["1.2.3.4", "2001:db8::1", "5.6.7.8"], f"parse {ips}")
# 2) good fetch stored
st = fs.sync_tor_exits("x")
doc = json.loads(r.get(K) or "{}")
check(st["ok"] and st["count"] == 150 and len(doc.get("ips", [])) == 150, f"store {st}")
# 3) truncated fetch keeps the previous list
body["v"] = "1.1.1.1\n2.2.2.2\n"
st = fs.sync_tor_exits("x")
doc = json.loads(r.get(K) or "{}")
check(not st["ok"] and len(doc["ips"]) == 150 and "kept" in st["error"], f"short {st}")
# 4) failed fetch keeps the previous list
body["v"] = None
st = fs.sync_tor_exits("x")
check(not st["ok"] and st["error"] == "boom" and len(json.loads(r.get(K))["ips"]) == 150, f"fail {st}")
# 5) no URL: off, nothing touched
st = fs.sync_tor_exits("")
check(not st["ok"] and st["error"] == "url not configured", f"nourl {st}")
r.delete(K)
print("fails=", fails)
sys.exit(1 if fails else 0)
