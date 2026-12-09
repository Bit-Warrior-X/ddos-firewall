-- resty.shield_tor against the live Redis, on the test key test:shield_tor.
local cjson = require "cjson.safe"
local redis = require "resty.redis"
local st = require "resty.shield_tor"
st.KEY = "test:shield_tor"
local red = redis:new()
assert(red:connect("unix:/tmp/redis.sock"))
local function put(v) if v == nil then red:del(st.KEY) else red:set(st.KEY, v) end end
local passes, fails = 0, 0
local function check(c, m)
    if c then passes = passes + 1 else fails = fails + 1; ngx.say("FAIL ", m) end
end
st.POLL = 0
st._reset()
put(nil)
check(st.is_exit("9.9.9.9") == false and st.count() == 0, "no key: nothing listed")
put(cjson.encode({ ips = { "9.9.9.9", "2001:db8::5", "9.9.9.9", 5 } }))
check(st.is_exit("9.9.9.9"), "v4 listed")
check(st.is_exit("2001:db8::5"), "v6 listed")
check(not st.is_exit("8.8.8.8"), "other ip not listed")
check(not st.is_exit(nil), "nil ip")
check(st.count() == 2, "dupes and non-strings skipped: " .. st.count())
put("{broken")
check(st.is_exit("9.9.9.9"), "corrupt payload keeps the last list")
put(nil)
check(st.is_exit("9.9.9.9"), "missing key keeps the last list")
put(cjson.encode({ ips = { "7.7.7.7" } }))
check(st.is_exit("7.7.7.7") and not st.is_exit("9.9.9.9"), "new list replaces old")
st.POLL = 300
put(cjson.encode({ ips = { "6.6.6.6" } }))
check(st.is_exit("6.6.6.6") == false, "within POLL no Redis read")
st._reset()
check(st.is_exit("6.6.6.6"), "after reset the new list is read")
-- A failed read retries after RETRY, not POLL.
local site_resolver = require "resty.site_resolver"
st._reset()
st.POLL, st.RETRY = 300, 0.2
site_resolver.mark_redis_down("test")
local down = site_resolver.redis_down()
check(st.is_exit("6.6.6.6") == false, "redis down: nothing yet")
-- clear the breaker the way it expires, then wait past RETRY
ngx.shared.site_resolver:flush_all()
ngx.sleep(0.3)
check(not down or st.is_exit("6.6.6.6"), "retried after RETRY, not POLL (breaker seen: " .. tostring(down) .. ")")
red:del(st.KEY)
ngx.say("passes=", passes, " fails=", fails)
