local sa = require "resty.site_attack"
local cjson = require "cjson.safe"
local d = ngx.shared.site_attack
local q = ngx.shared.shield_queue
local fails, passes = 0, 0
local function ok(c, msg) if c then passes = passes + 1 else fails = fails + 1; ngx.say("FAIL: ", msg) end end
local function reports()
    local out = {}
    while true do
        local raw = q:lpop("report_q"); if not raw then break end
        local ev = cjson.decode(raw); out[#out+1] = ev.payload
    end
    q:flush_all()
    return out
end
local T = 1800000000
ngx.now = function() return T end
local sid = 7
local S = { attackMode = "auto", attackThresholdRpm = 600, attackMultiple = 5 }
local function add(rpm_per_s) d:incr("n:" .. sid .. ":" .. math.floor(T / 10), rpm_per_s, 0, 90) end
-- 15 minutes calm at 100 rpm (100/60 per s -> add 10 per 6 s)
for i = 1, 900 do
    if i % 6 == 0 then add(10) end
    T = T + 1
    local on = sa._armed(d, sid, S, "1.1.1.1", T)
    ok(not on, "calm must not arm (t=" .. i .. ")")
end
local base = d:get("base:" .. sid)
ok(base and base > 90 and base < 110, "baseline ~100, got " .. tostring(base))
ok((d:get("bn:" .. sid) or 0) >= 10, "learned >=10 minutes")
local trig = sa._trigger_of(d, sid, S)
ok(trig > 450 and trig < 550, "trigger = 5x100 capped by 600 -> ~500, got " .. tostring(trig))
reports()
-- established viewer: answered while calm
d:set("ok:" .. sid .. ":9.9.9.9", T - 300, 3600)
-- flood 1200 rpm (20/s)
local armed_at
for i = 1, 120 do
    add(20); T = T + 1
    if sa._armed(d, sid, S, "6.6.6.6", T) and not armed_at then armed_at = i end
end
ok(armed_at and armed_at <= 40, "armed within 40s of flood, got " .. tostring(armed_at))
local r = reports()
ok(#r >= 1 and r[1].decision == "attack_state" and r[1].detail:match("^armed"), "armed reported: " .. cjson.encode(r))
-- check(): established passes; new IP limited then banned
ok(sa.check(sid, "9.9.9.9", S) == nil, "established viewer not limited")
local first_refuse, ban
for i = 1, 200 do
    local det, ttl = sa.check(sid, "5.5.5.5", S)
    if det and not first_refuse then first_refuse = i end
    if ttl then ban = i end
end
ok(first_refuse == sa.IP_LIMIT + 1, "first refusal at limit+1, got " .. tostring(first_refuse))
ok(ban == sa.IP_BAN_AT + 1, "ban at IP_BAN_AT+1, got " .. tostring(ban))
-- calm again: 100 rpm -> disarm after release + 60s
reports()
local off_at
for i = 1, 300 do
    if i % 6 == 0 then add(10) end
    T = T + 1
    if not sa._armed(d, sid, S, "1.1.1.1", T) and not off_at then off_at = i end
end
ok(off_at and off_at > 60 and off_at < 200, "disarmed after calm, got " .. tostring(off_at))
r = reports()
local ended = false
for _, p in ipairs(r) do if p.detail:match("^ended") then ended = true end end
ok(ended, "ended reported: " .. cjson.encode(r))
ok(sa.check(sid, "4.4.4.4", S) == nil, "not armed -> no limit")
-- always / off
local A = { attackMode = "always" }
ok(sa._armed(d, 8, A, "1.1.1.1", T) == true, "always armed")
d:set("on:8", T - 100)
T = T + 1
ok(sa._armed(d, 8, { attackMode = "off" }, "1.1.1.1", T) == false, "off not armed")
ok(d:get("on:8") == nil, "off clears leftover armed state")
-- threshold path without learned baseline
local S2 = { attackMode = "auto", attackThresholdRpm = 300, attackMultiple = 5 }
local function add2(n) d:incr("n:9:" .. math.floor(T / 10), n, 0, 90) end
local a2
for i = 1, 90 do add2(10); T = T + 1; if sa._armed(d, 9, S2, "1.1.1.1", T) and not a2 then a2 = i end end
ok(a2 ~= nil, "threshold arms a site with no learned baseline")
-- log(): counts and establishes
ngx.var.site_id = "11"
local b = math.floor(T / 10)
sa.log(200)
sa.log(404)
ok(d:get("n:11:" .. b) == 2, "log counts every request")
ok(d:get("ok:11:127.0.0.1") ~= nil, "200 marks IP established")
ngx.var.site_id = "12"
sa.log(500)
ok(d:get("ok:12:127.0.0.1") == nil, "error does not establish")
ngx.var.acl_blocked = "1"; sa.log(200); ngx.var.acl_blocked = "0"
ok(d:get("ok:12:127.0.0.1") == nil, "refused request does not establish")
ngx.say("passes=", passes, " fails=", fails)
