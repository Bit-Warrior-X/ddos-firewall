-- Per-site Attack mode (a general rule: every site, not only the Shield add-on).
--
-- Site settings (resty.shield_config):
--   attackMode          "off" | "auto" | "always"   (default "auto")
--   attackThresholdRpm  arm when the site gets this many requests a minute
--   attackMultiple      ...or this many times its learned normal rate
--
-- How it works:
--   * The log phase counts every request of a site in 10 s buckets and marks
--     IPs that got a successful answer as "established" (viewers, visitors).
--   * Once a second one worker re-evaluates each active site: the rate is the
--     last 60 complete seconds. While the site is calm a per-minute moving
--     average learns its normal rate. Auto arms above the threshold, or above
--     multiple x normal once LEARN_MINUTES minutes were learned (never below
--     MIN_MULTIPLE_RPM, so a quiet site is not armed by a handful of hits).
--     It disarms after the rate stays under half the arming level for
--     EXIT_CALM seconds (and was armed at least MIN_ARMED seconds).
--   * Armed: IPs that are not established may send IP_LIMIT requests per
--     10 s to the site; more are refused (444), and an IP that keeps going to
--     IP_BAN_AT is banned from the site for BAN_TTL. Established IPs (an
--     answer at least ESTABLISHED_AGE seconds old) are not limited here, so
--     people already watching are not cut. L7 Guard still applies to all.
--   * Start, new peaks and end are reported as Shield decision
--     "attack_state"; refusals as decision "attack".
local ngx = ngx
local floor, max, min = math.floor, math.max, math.min
local tonumber, tostring = tonumber, tostring

local _M = { _VERSION = "1.0.0" }

local SHM = "site_attack"
local SHM_FALLBACK = "shield_cfg"

local BUCKET = 10
local WINDOW_BUCKETS = 6           -- 60 s
local MIN_MULTIPLE_RPM = 300
local LEARN_MINUTES = 10
local BASE_ALPHA = 0.1
local BASE_TTL = 7 * 86400
local EXIT_CALM = 60
local MIN_ARMED = 60
local RELEASE_FACTOR = 0.5
local PEAK_STEP = 1.5
local PEAK_REPORT_EVERY = 60

local IP_LIMIT = 60                -- per 10 s, new IPs while armed
local IP_BAN_AT = 180
local BAN_TTL = 600

local ESTABLISHED_TTL = 3600
local ESTABLISHED_AGE = 60
local ESTABLISHED_REFRESH = 60

local STATE_L1_TTL = 1

_M.IP_LIMIT = IP_LIMIT
_M.IP_BAN_AT = IP_BAN_AT
_M.BAN_TTL = BAN_TTL

local function shm()
    return ngx.shared[SHM] or ngx.shared[SHM_FALLBACK]
end

local function now()
    return ngx.now()
end

-- Worker-local caches: armed state per site, last "established" refresh per
-- site+IP (bounded LRU).
local state_l1 = {}
local lru
do
    local ok, lrucache = pcall(require, "resty.lrucache")
    if ok then
        lru = lrucache.new(20000)
    end
end

local function mode_of(settings)
    local m = tostring(settings and settings.attackMode or "auto"):lower()
    if m ~= "off" and m ~= "always" then
        m = "auto"
    end
    return m
end
_M.mode_of = mode_of

local function report(site_id, ip, detail)
    local ok, decisions = pcall(require, "resty.shield_decisions")
    if ok and decisions.decision then
        decisions.decision(site_id, "attack_state", { ip = ip, detail = detail })
    end
end

--- Requests in the last 60 complete seconds.
local function rate(d, sid, t)
    local b = floor(t / BUCKET)
    local n = 0
    for i = 1, WINDOW_BUCKETS do
        n = n + (d:get("n:" .. sid .. ":" .. (b - i)) or 0)
    end
    return n
end
_M._rate = rate

--- Arming level for this site: threshold, or multiple x learned normal.
local function trigger_of(d, sid, settings)
    local thr = tonumber(settings.attackThresholdRpm) or 3000
    if thr < 1 then
        thr = 1
    end
    local mult = tonumber(settings.attackMultiple) or 5
    if mult < 1 then
        mult = 1
    end
    local base = d:get("base:" .. sid)
    local learned = d:get("bn:" .. sid) or 0
    if base and learned >= LEARN_MINUTES then
        return min(thr, max(MIN_MULTIPLE_RPM, mult * base)), base
    end
    return thr, base
end
_M._trigger_of = trigger_of

local function disarm(d, sid, ip, t, why)
    local since = d:get("on:" .. sid)
    if not since then
        return
    end
    local peak = d:get("pk:" .. sid) or 0
    d:delete("on:" .. sid)
    d:delete("calm:" .. sid)
    d:delete("pk:" .. sid)
    d:delete("pkr:" .. sid)
    report(sid, ip, string.format("ended after %ds peak=%d rpm (%s)",
        floor(t - since), peak, why))
end

--- One evaluation of one site (one worker per site per second).
local function evaluate(d, sid, settings, ip, t)
    local mode = mode_of(settings)
    if mode ~= "auto" then
        -- off: nothing armed; always: armed by definition, no state kept.
        disarm(d, sid, ip, t, "mode " .. mode)
        return
    end
    local rpm = rate(d, sid, t)
    local trigger, base = trigger_of(d, sid, settings)
    local since = d:get("on:" .. sid)
    if not since then
        if rpm >= trigger then
            d:set("on:" .. sid, t)
            d:set("pk:" .. sid, rpm)
            d:set("pkr:" .. sid, rpm .. " " .. t)
            d:delete("calm:" .. sid)
            report(sid, ip, string.format("armed rpm=%d trigger=%d normal=%d",
                rpm, floor(trigger), floor(base or 0)))
            return
        end
        -- Learn the normal rate once a minute, only while calm.
        -- Plain mean over the first LEARN_MINUTES samples (one slow first
        -- minute must not drag the result for long), moving average after.
        if d:add("bt:" .. sid .. ":" .. floor(t / 60), true, 120) then
            local n = d:incr("bn:" .. sid, 1, 0) or 1
            d:expire("bn:" .. sid, BASE_TTL)
            local nb
            if not base or n <= 1 then
                nb = rpm
            elseif n <= LEARN_MINUTES then
                nb = base + (rpm - base) / n
            else
                nb = base * (1 - BASE_ALPHA) + rpm * BASE_ALPHA
            end
            d:set("base:" .. sid, nb, BASE_TTL)
        end
        return
    end

    local peak = d:get("pk:" .. sid) or 0
    if rpm > peak then
        d:set("pk:" .. sid, rpm)
        local last = d:get("pkr:" .. sid)
        local last_rpm, last_at = 0, 0
        if last then
            local a, b2 = last:match("^(%d+) ([%d.]+)$")
            last_rpm, last_at = tonumber(a) or 0, tonumber(b2) or 0
        end
        if rpm >= last_rpm * PEAK_STEP and t - last_at >= PEAK_REPORT_EVERY then
            d:set("pkr:" .. sid, rpm .. " " .. t)
            report(sid, ip, string.format("peak rpm=%d", rpm))
        end
    end
    if rpm < trigger * RELEASE_FACTOR then
        local calm = d:get("calm:" .. sid)
        if not calm then
            d:set("calm:" .. sid, t)
        elseif t - calm >= EXIT_CALM and t - since >= MIN_ARMED then
            disarm(d, sid, ip, t, "traffic settled")
        end
    else
        d:delete("calm:" .. sid)
    end
end
_M._evaluate = evaluate

--- Is the site armed? Returns armed, since (0 for mode "always").
local function armed(d, sid, settings, ip, t)
    local mode = mode_of(settings)
    if mode == "always" then
        return true, 0
    end
    if d:add("tk:" .. sid .. ":" .. floor(t), true, 2) then
        evaluate(d, sid, settings, ip, t)
        state_l1[sid] = nil
    end
    if mode == "off" then
        return false
    end
    local c = state_l1[sid]
    if c and t - c.at < STATE_L1_TTL then
        return c.on ~= nil, c.on
    end
    local on = d:get("on:" .. sid)
    state_l1[sid] = { at = t, on = on }
    return on ~= nil, on
end
_M._armed = armed

local function established(d, sid, ip, t)
    local first = d:get("ok:" .. sid .. ":" .. ip)
    return first ~= nil and t - first >= ESTABLISHED_AGE
end

--- Access phase (resty.shield, after the access-mode and trap rules).
-- Returns nil to let the request on, or decision detail, ban_ttl to refuse.
function _M.check(site_id, ip, settings)
    local sid = tonumber(site_id) or 0
    if sid <= 0 or not ip or ip == "" then
        return nil
    end
    local d = shm()
    if not d then
        return nil
    end
    local t = now()
    local on = armed(d, sid, settings, ip, t)
    if not on or established(d, sid, ip, t) then
        return nil
    end
    local n = d:incr("ip:" .. sid .. ":" .. ip .. ":" .. floor(t / BUCKET), 1, 0, BUCKET * 2) or 0
    if n <= IP_LIMIT then
        return nil
    end
    if n == IP_BAN_AT + 1 then
        return "attack mode: new IP over " .. IP_LIMIT .. "/10s, banned", BAN_TTL
    end
    return "attack mode: new IP over " .. IP_LIMIT .. "/10s", nil
end

--- Log phase: count the request; remember IPs that got an answer.
function _M.log(status)
    local var = ngx.var
    local sid = tonumber(var.site_id)
    if not sid or sid <= 0 then
        return
    end
    local d = shm()
    if not d then
        return
    end
    local t = now()
    d:incr("n:" .. sid .. ":" .. floor(t / BUCKET), 1, 0, BUCKET * (WINDOW_BUCKETS + 3))

    status = tonumber(status or var.status) or 0
    if status < 200 or status >= 400 or var.acl_blocked == "1" then
        return
    end
    local ip = var.remote_addr
    if not ip or ip == "" then
        return
    end
    local key = "ok:" .. sid .. ":" .. ip
    if lru then
        local last = lru:get(key)
        if last and t - last < ESTABLISHED_REFRESH then
            return
        end
        lru:set(key, t)
    end
    -- New IPs only become established while the site is calm; while armed
    -- an IP that already was keeps its entry alive.
    local on = d:get("on:" .. sid)
    if not on then
        local ok = d:add(key, t, ESTABLISHED_TTL)
        if ok then
            return
        end
    end
    d:expire(key, ESTABLISHED_TTL)
end

return _M
