-- Proxy Shield smart detection: a behaviour score per site and IP
-- (a general rule, settings.smartMode "off" | "monitor" | "on").
--
-- Signals, each counted per site + IP in WINDOW-second windows:
--   flood         FLOOD requests in a window                         +40
--   errors        ERR_MIN+ requests, at least half answered >= 400   +25
--   scan          SCAN_404 answers 404 in a window                   +35
--   failed_login  FAILED_LOGIN answers 401 / 403 in a window         +30
--   ua_churn      User-Agent changed CHURN times in 10 minutes       +20
--   mac           device-ID (MAC) scan, from the Xtream profile      +35
-- Signals that fire in the same window add up. At SCORE_BAN or more the IP
-- gets decision "smart" (dry-run in monitor mode); in "on" mode it is also
-- banned from the site, 5 min -> 15 min -> 1 h -> 6 h -> 24 h for repeat
-- offenders. One signal alone never bans (each is below SCORE_BAN), so a
-- busy but well-behaved client is left alone; L7 Guard handles raw floods.
--
-- The access phase (resty.shield) marks requests that passed the site's
-- rules and are not whitelisted; the log phase counts their answers.
local ngx = ngx
local floor = math.floor
local tonumber, tostring = tonumber, tostring

local _M = { _VERSION = "1.0.0" }

local SHM = "shield_cfg"
local WINDOW = 60
local FLOOD = 600
local ERR_MIN = 20
local SCAN_404 = 30
local FAILED_LOGIN = 10
local CHURN = 8
local CHURN_WINDOW = 600
local SCORE_BAN = 50
local LADDER = { 300, 900, 3600, 21600, 86400 }
local OFFENSE_MEMORY = 86400

local POINTS = { flood = 40, errors = 25, scan = 35, failed_login = 30, ua_churn = 20, mac = 35 }
local BITS = { flood = 1, errors = 2, scan = 4, failed_login = 8, ua_churn = 16, mac = 32 }
local ORDER = { "flood", "errors", "scan", "failed_login", "ua_churn", "mac" }

_M.POINTS = POINTS
_M.SCORE_BAN = SCORE_BAN
_M.LADDER = LADDER
_M.WINDOW = WINDOW
_M.FLOOD = FLOOD
_M.ERR_MIN = ERR_MIN
_M.SCAN_404 = SCAN_404
_M.FAILED_LOGIN = FAILED_LOGIN

local function shm()
    return ngx.shared[SHM]
end

local function mode_of(settings)
    local m = tostring(settings and settings.smartMode or "off"):lower()
    if m ~= "monitor" and m ~= "on" then
        return "off"
    end
    return m
end
_M.mode_of = mode_of

local function score_of(bits)
    local score, names = 0, {}
    for _, name in ipairs(ORDER) do
        if bits % (BITS[name] * 2) >= BITS[name] then
            score = score + POINTS[name]
            names[#names + 1] = name
        end
    end
    return score, table.concat(names, "+")
end
_M._score_of = score_of

-- Ban hook, set by resty.shield (its add_ban knows the temp blacklist).
local ban_fn
function _M.set_ban(fn)
    ban_fn = fn
end

local function report(site_id, ip, dry, detail)
    local ok, decisions = pcall(require, "resty.shield_decisions")
    if ok and decisions.decision then
        decisions.decision(site_id, "smart", { ip = ip, dry_run = dry, detail = detail })
    end
end

--- A signal fired for site + IP. Returns score, decided (true when this
--- signal pushed the window's score to SCORE_BAN).
function _M.signal(site_id, ip, settings, name, t)
    local mode = mode_of(settings)
    local bit = BITS[name]
    if mode == "off" or not bit then
        return 0, false
    end
    local d = shm()
    if not d then
        return 0, false
    end
    t = t or ngx.now()
    local win = floor(t / WINDOW)
    local base = site_id .. ":" .. ip .. ":" .. win
    local key = "sm:b:" .. base
    local bits = d:get(key) or 0
    if bits % (bit * 2) >= bit then
        return (score_of(bits)), false
    end
    -- Racing workers may both add the same bit; the decision below is
    -- still taken once ("sm:d:" add).
    bits = d:incr(key, bit, 0, WINDOW * 2) or bit
    local score, names = score_of(bits)
    if score < SCORE_BAN or not d:add("sm:d:" .. base, true, WINDOW * 2) then
        return score, false
    end
    local detail = "score=" .. score .. " " .. names
    if mode ~= "on" then
        report(site_id, ip, true, detail)
        return score, true
    end
    local off_key = "smart:off:" .. ip
    local offenses = d:incr(off_key, 1, 0, OFFENSE_MEMORY) or 1
    local ttl = LADDER[math.min(offenses, #LADDER)]
    report(site_id, ip, false, detail .. " ban=" .. ttl .. "s")
    if ban_fn then
        ban_fn(ip, ttl, "smart", site_id)
    end
    return score, true
end

--- Access phase: User-Agent churn for this site + IP.
function _M.observe_ua(site_id, ip, settings)
    if mode_of(settings) == "off" then
        return
    end
    local d = shm()
    if not d then
        return
    end
    local ua = ngx.var.http_user_agent or ""
    if ua == "" then
        return
    end
    local ua_key = "ua:" .. site_id .. ":" .. ip
    local prev = d:get(ua_key)
    if prev == ua then
        return
    end
    d:set(ua_key, ua, CHURN_WINDOW)
    if prev then
        local churn = d:incr("uac:" .. site_id .. ":" .. ip, 1, 0, CHURN_WINDOW) or 1
        if churn >= CHURN then
            _M.signal(site_id, ip, settings, "ua_churn")
        end
    end
end

-- Requests marked in the access phase, by request identity (ngx.ctx does
-- not survive cache_manager's ngx.exec; see resty.shield_streams).
local pending = {}

local function request_ident()
    local var = ngx.var
    return tostring(var.connection) .. ":" .. tostring(var.connection_requests)
        .. ":" .. tostring(ngx.req.start_time())
end

--- Access phase: count this request's answer in the log phase.
function _M.mark(site_id, ip, settings)
    if mode_of(settings) == "off" then
        return
    end
    pending[request_ident()] = { site_id, ip, settings }
end

--- Count one answer; t and status are passed by tests.
function _M.count(site_id, ip, settings, status, t)
    local d = shm()
    if not d then
        return
    end
    t = t or ngx.now()
    local win = floor(t / WINDOW)
    local base = site_id .. ":" .. ip .. ":" .. win
    local ttl = WINDOW * 2
    local n = d:incr("sm:n:" .. base, 1, 0, ttl) or 1
    if n == FLOOD then
        _M.signal(site_id, ip, settings, "flood", t)
    end
    status = tonumber(status) or 0
    local e
    if status >= 400 then
        e = d:incr("sm:e:" .. base, 1, 0, ttl) or 1
    else
        e = d:get("sm:e:" .. base) or 0
    end
    -- Check the ratio from ERR_MIN requests on, once per window.
    if n >= ERR_MIN and e * 2 >= n and not d:get("sm:eb:" .. base) then
        d:set("sm:eb:" .. base, true, ttl)
        _M.signal(site_id, ip, settings, "errors", t)
    end
    if status == 404 then
        if (d:incr("sm:404:" .. base, 1, 0, ttl) or 1) == SCAN_404 then
            _M.signal(site_id, ip, settings, "scan", t)
        end
    elseif status == 401 or status == 403 then
        if (d:incr("sm:auth:" .. base, 1, 0, ttl) or 1) == FAILED_LOGIN then
            _M.signal(site_id, ip, settings, "failed_login", t)
        end
    end
end

--- Log phase.
function _M.log()
    if next(pending) == nil then
        return
    end
    local ident = request_ident()
    local p = pending[ident]
    if not p then
        return
    end
    pending[ident] = nil
    _M.count(p[1], p[2], p[3], ngx.var.status)
end

return _M
