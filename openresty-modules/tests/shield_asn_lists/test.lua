-- resty.shield_asn_lists against the live Redis, on the test key test:shield_asn.
local cjson = require "cjson.safe"
local redis = require "resty.redis"
local al = require "resty.shield_asn_lists"
al.KEY = "test:shield_asn"
local red = redis:new()
assert(red:connect("unix:/tmp/redis.sock"))
local function put(v) if v == nil then red:del(al.KEY) else red:set(al.KEY, v) end end
local passes, fails = 0, 0
local function check(c, m)
    if c then passes = passes + 1 else fails = fails + 1; ngx.say("FAIL ", m) end
end
al.POLL = 0
al._reset()
put(nil)
check(al.classify(16509) == nil, "no key: nothing listed")
put(cjson.encode({ vpn = { 9009, "209854" }, dc = { 16509, 9009, -1, "x" } }))
check(al.classify(9009) == "vpn", "vpn wins over dc")
check(al.classify("209854") == "vpn", "string ASN")
check(al.classify(16509) == "datacenter", "dc listed")
check(al.classify(7922) == nil, "other ASN")
check(al.classify(nil) == nil and al.classify(0) == nil, "nil / 0")
put("{broken")
check(al.classify(16509) == "datacenter", "corrupt payload keeps the last sets")
put(cjson.encode({ vpn = {}, dc = { 15169 } }))
check(al.classify(15169) == "datacenter" and al.classify(16509) == nil, "new sets replace old")
al.POLL = 300
put(cjson.encode({ vpn = {}, dc = { 8075 } }))
check(al.classify(8075) == nil, "within POLL no Redis read")
local site_resolver = require "resty.site_resolver"
al._reset()
al.POLL, al.RETRY = 300, 0.2
site_resolver.mark_redis_down("test")
check(al.classify(8075) == nil, "redis down: nothing yet")
ngx.shared.site_resolver:flush_all()
ngx.sleep(0.3)
check(al.classify(8075) == "datacenter", "retried after RETRY, not POLL")
red:del(al.KEY)
ngx.say("passes=", passes, " fails=", fails)
