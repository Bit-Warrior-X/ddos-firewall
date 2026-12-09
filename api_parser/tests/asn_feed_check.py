# Checks core.feed_sync's VPN / datacenter ASN lists against a live Redis on
# an edge, using the test key test:shield_asn and stubbed fetches:
#   cd /tmp && python3.10 <repo>/api_parser/tests/asn_feed_check.py
# Prints "fails= 0" when all pass. Needs the installed Angelos config.
import sys, json
HERE = __import__("os").path.dirname(__import__("os").path.abspath(__file__))
sys.path.insert(0, HERE + "/..")
sys.path.insert(1, "/usr/local/share/dorian/angelos")
import importlib.util
from core.redis_client import RedisClient
spec = importlib.util.spec_from_file_location("fs", HERE + "/../core/feed_sync.py")
fs = importlib.util.module_from_spec(spec); spec.loader.exec_module(fs)
fs.ASN_LISTS_KEY = "test:shield_asn"
r = RedisClient.get_client(); K = fs.ASN_LISTS_KEY; r.delete(K)
fails = 0
def check(c, m):
    global fails
    if not c: fails += 1; print("FAIL", m)
bodies = {
    "vpn": "\n".join(f"AS{9000 + i} # vpn {i}" for i in range(10)),
    "dc": "\n".join(f"AS{16000 + i} # dc {i}" for i in range(150)),
}
fs._fetch = lambda url, timeout=60: (bodies.get(url) is not None, bodies.get(url) or "boom")
urls = {"vpn": "vpn", "dc": "dc"}
# 1) parse
asns = fs._parse_asn_list("AS16509 # AMAZON\nas15169\n# AS1 comment\nAS16509 dup\nASX\n  AS3223 # x\n")
check(asns == [16509, 15169, 3223], f"parse {asns}")
# 2) both fresh
st = fs.sync_asn_lists(urls)
doc = json.loads(r.get(K))
check(st["ok"] and st["vpn"] == 10 and st["dc"] == 150 and doc["vpn"][0] == 9000, f"both {st}")
# 3) dc fetch fails: dc kept, vpn updated, not ok
bodies["vpn"] = "\n".join(f"AS{7000 + i}" for i in range(6)); bodies["dc"] = None
st = fs.sync_asn_lists(urls)
doc = json.loads(r.get(K))
check(not st["ok"] and len(doc["dc"]) == 150 and doc["vpn"][0] == 7000 and "dc: boom" in st["error"], f"dc fail {st}")
# 4) short vpn list kept
bodies["vpn"] = "AS1\nAS2\n"; bodies["dc"] = "\n".join(f"AS{16000 + i}" for i in range(120))
st = fs.sync_asn_lists(urls)
doc = json.loads(r.get(K))
check(doc["vpn"][0] == 7000 and len(doc["dc"]) == 120 and "kept" in st["error"], f"short {st}")
# 5) both fail: key untouched
before = r.get(K); bodies = {}
st = fs.sync_asn_lists(urls)
check(not st["ok"] and r.get(K) == before, f"both fail {st}")
r.delete(K)
print("fails=", fails)
sys.exit(1 if fails else 0)
