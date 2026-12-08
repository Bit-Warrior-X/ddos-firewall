# Checks core.shield_report_sync against a live Redis on an edge, using the
# test key test:shield_report_queue and fake panel handlers:
#   cd /tmp && python3.10 <repo>/api_parser/tests/shield_report_queue_check.py
# Prints "fails= 0" when all pass. Needs the installed Angelos config.
import sys, json
HERE = __import__("os").path.dirname(__import__("os").path.abspath(__file__))
sys.path.insert(0, HERE + "/..")
sys.path.insert(1, "/usr/local/share/dorian/angelos")
import importlib.util
from core.redis_client import RedisClient
spec = importlib.util.spec_from_file_location("srs", HERE + "/../core/shield_report_sync.py")
srs = importlib.util.module_from_spec(spec); spec.loader.exec_module(srs)
RedisClient.SHIELD_REPORT_QUEUE = "test:shield_report_queue"
r = RedisClient.get_client(); K = RedisClient.SHIELD_REPORT_QUEUE; r.delete(K)
fails = 0
def check(c, m):
    global fails
    if not c: fails += 1; print("FAIL", m)
def ev(i, ip=None): return json.dumps({"kind": "decision", "payload": {"site_id": 1, "ip": ip or f"10.0.0.{i}", "decision": "ban", "n": i}})
sent_log = []
behaviour = {}
def handler(p):
    b = behaviour.get(p["n"], "ok")
    if b == "crash": raise SystemExit("simulated process death")
    if b == "retry": return False, 503
    if b == "drop": return False, 400
    sent_log.append(p["n"]); return True, 200
for k in list(srs._KIND_HANDLERS): srs._KIND_HANDLERS[k] = handler
srs.time.sleep = lambda s: None
# 1) all ok: queue drained
r.rpush(K, *[ev(i) for i in range(5)])
sent, more = srs._flush_once(50, 1)
check(sent == 5 and r.llen(K) == 0, f"all sent, left {r.llen(K)}")
# 2) retryable failure mid-lane keeps the rest, in order; drop is removed
sent_log.clear(); behaviour = {2: "drop", 3: "retry"}
r.rpush(K, *[ev(i, "1.1.1.1") for i in range(5)])
srs._flush_once(50, 1)
left = [json.loads(x)["payload"]["n"] for x in r.lrange(K, 0, -1)]
check(sent_log == [0, 1] and left == [3, 4], f"sent {sent_log} left {left}")
# 3) process dies mid-batch: nothing lost (old code lost the whole popped batch)
r.delete(K); behaviour = {2: "crash"}; sent_log.clear()
r.rpush(K, *[ev(i, "2.2.2.2") for i in range(5)])
try:
    srs._flush_once(50, 1)
except SystemExit:
    pass
left = [json.loads(x)["payload"]["n"] for x in r.lrange(K, 0, -1)]
check(left == [0, 1, 2, 3, 4], f"after crash queue holds {left} (sent before crash {sent_log}: resent later)")
# 4) concurrent lanes: one lane fails, other lane's items removed
r.delete(K); behaviour = {10: "retry"}; sent_log.clear()
ips = []
c = 0
while len(ips) < 2:
    ip = f"9.9.{c}.1"; c += 1
    lane = hash(srs._lane_key({"site_id": 1, "ip": ip})) % 2
    if lane not in [l for _, l in ips]: ips.append((ip, lane))
r.rpush(K, *[ev(i, ips[i % 2][0]) for i in range(10, 16)])
srs._flush_once(50, 2)
left = sorted(json.loads(x)["payload"]["n"] for x in r.lrange(K, 0, -1))
check(left == [10, 12, 14] and sorted(sent_log) == [11, 13, 15], f"lanes left {left} sent {sorted(sent_log)}")
# 5) new items appended during send are not removed
r.delete(K); behaviour = {}; sent_log.clear()
r.rpush(K, *[ev(i) for i in range(3)])
orig = handler
def h2(p):
    if p["n"] == 0: r.rpush(K, ev(99))
    return orig(p)
for k in list(srs._KIND_HANDLERS): srs._KIND_HANDLERS[k] = h2
srs._flush_once(50, 1)
left = [json.loads(x)["payload"]["n"] for x in r.lrange(K, 0, -1)]
check(left == [99], f"appended item kept, left {left}")
r.delete(K)
print("fails=", fails)
