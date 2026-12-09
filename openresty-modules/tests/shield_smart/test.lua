local sm = require "resty.shield_smart"
local cjson = require "cjson.safe"
local q = ngx.shared.shield_queue
local d = ngx.shared.shield_cfg
local fails, passes = 0, 0
local function ok(c, m) if c then passes = passes + 1 else fails = fails + 1; ngx.say("FAIL: ", m) end end
local bans = {}
sm.set_ban(function(ip, ttl, reason, sid) bans[#bans + 1] = { ip = ip, ttl = ttl, sid = sid } end)
local function reports()
    local out = {}
    while true do
        local raw = q:lpop("report_q"); if not raw then break end
        out[#out + 1] = cjson.decode(raw).payload
    end
    q:flush_all()
    return out
end
local T = 1800000000 -- window start (divisible by 60)
local OFF, MON, ON = { smartMode = "off" }, { smartMode = "monitor" }, { smartMode = "on" }
-- off: nothing
for i = 1, 50 do sm.count(1, "1.1.1.1", OFF, 404, T) end
ok(#reports() == 0 and #bans == 0, "off does nothing")
ok(d:get("sm:n:1:1.1.1.1:" .. math.floor(T / 60)) == 50, "counts even in off (count called directly)")
d:flush_all()
-- monitor: 404 scan -> errors (+25) at 20 then scan (+35) at 30 = 60 -> dry-run decision
for i = 1, 40 do sm.count(2, "2.2.2.2", MON, 404, T + 1) end
local r = reports()
ok(#r == 1 and r[1].decision == "smart" and r[1].dry_run == true and r[1].detail:match("score=60 errors%+scan"), "monitor scan decision: " .. cjson.encode(r))
ok(#bans == 0, "monitor never bans")
-- on: a pure flood of 200s is one signal (40) -> no decision
for i = 1, 700 do sm.count(3, "3.3.3.3", ON, 200, T + 2) end
ok(#reports() == 0 and #bans == 0, "flood alone does not ban")
-- on: credential stuffing: 401s -> errors (25) + failed_login (30) = 55 -> ban 300
for i = 1, 25 do sm.count(4, "4.4.4.4", ON, 401, T + 3) end
r = reports()
ok(#r == 1 and r[1].dry_run == false and r[1].detail:match("errors%+failed_login"), "stuffing decision: " .. cjson.encode(r))
ok(#bans == 1 and bans[1].ttl == 300 and bans[1].sid == 4, "first ban 5 min")
-- same window: no second decision
for i = 1, 50 do sm.count(4, "4.4.4.4", ON, 404, T + 4) end
ok(#reports() == 0 and #bans == 1, "one decision per window")
-- next window, again -> 15 min
for i = 1, 25 do sm.count(4, "4.4.4.4", ON, 403, T + 61) end
ok(#bans == 2 and bans[2].ttl == 900, "repeat offender 15 min, got " .. tostring(bans[2] and bans[2].ttl))
reports()
-- mostly fine traffic with some errors: below ratio -> nothing
for i = 1, 100 do sm.count(5, "5.5.5.5", ON, (i % 4 == 0) and 404 or 200, T + 5) end
ok(#reports() == 0 and #bans == 2, "25% errors is fine")
-- ua churn alone (20) no; + errors in same window -> 45 still no; + flood -> 85 yes
ok(select(2, sm.signal(6, "6.6.6.6", ON, "ua_churn", T + 6)) == false, "ua churn alone no decision")
ok(select(2, sm.signal(6, "6.6.6.6", ON, "errors", T + 6)) == false, "churn+errors 45 no decision")
local sc, dec = sm.signal(6, "6.6.6.6", ON, "flood", T + 6)
ok(dec == true and sc == 85, "churn+errors+flood decides, score " .. tostring(sc))
-- mac + scan (Xtream device-ID scan) -> 70
reports()
sm.signal(7, "7.7.7.7", ON, "mac", T + 7)
local _, dec2 = sm.signal(7, "7.7.7.7", ON, "scan", T + 7)
ok(dec2 == true, "mac+scan decides")
ok(sm._score_of(63) == 185, "all signals add up")
ngx.say("passes=", passes, " fails=", fails)
