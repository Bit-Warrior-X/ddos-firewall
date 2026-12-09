-- Proxy Shield request pipeline (Athens).
-- General rules, for every site (each off until the site turns it on):
--   feeds → access mode → direct IP → traps → attack mode → filters →
--   ASN/nettype → smart.
-- Shield add-on, only when settings.enabled and profile "xtream":
--   API rate/auto-ban → user gates → sharing → MAC → streams.
local ngx = ngx
local cjson = require "cjson.safe"
local lrucache = require "resty.lrucache"
local shield_config = require "resty.shield_config"
local shield_xtream = require "resty.shield_xtream"
local shield_decisions = require "resty.shield_decisions"
local geo_lookup = require "resty.geo_lookup"
local temp_blacklist = require "resty.temp_blacklist"
local site_attack = require "resty.site_attack"
local ok_mm, maxminddb = pcall(require, "resty.maxminddb")
if not ok_mm then
    maxminddb = nil
end

local _M = { _VERSION = "1.0.0" }

local SHM = "shield_cfg"
local TRAP_RE = [[(?i)(?:/\.env(?:$|/)|/\.git(?:$|/)|/wp-login\.php|/wp-admin(?:$|/)|/xmlrpc\.php|/vendor/phpunit|/phpmyadmin|/adminer|\.php~|\.bak(?:$|\?)|/cgi-bin/|/actuator/)]]

local SMART_LADDER = { 300, 900, 3600, 21600, 86400 } -- 5m 15m 1h 6h 24h

-- Per-worker cache of per-IP geo facts (ASN, ISP and ISP-derived nettype).
-- The mmdb is static for the life of a worker, so only the size bounds it.
local IPINFO_TTL = 600
local ipinfo_cache = lrucache.new(50000)

local function dict()
    return ngx.shared[SHM]
end

local function ipv4_to_int(ip)
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then
        return nil
    end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if not a or a > 255 or b > 255 or c > 255 or d > 255 then
        return nil
    end
    return a * 16777216 + b * 65536 + c * 256 + d
end

local function ip_in_feeds(ip)
    local ranges, count = shield_config.feed_ranges()
    -- Large lists are enforced via nft shield_feeds; skip the L7 check.
    if count == 0 or count > 500 then
        return false
    end
    local ip_int = ipv4_to_int(ip)
    if not ip_int then
        return false
    end
    return shield_config.ranges_contain(ranges, ip_int)
end

local function host_is_ip_literal(host)
    if not host or host == "" then
        return false
    end
    host = host:match("^%[(.-)%]$") or host
    host = host:match("^([^:]+)") or host
    if host:match("^%d+%.%d+%.%d+%.%d+$") then
        return ipv4_to_int(host) ~= nil
    end
    -- crude IPv6
    if host:find(":", 1, true) then
        return true
    end
    return false
end

local function normalize_asn(v)
    if v == nil then
        return nil
    end
    local s = tostring(v):upper():gsub("^AS", "")
    local n = tonumber(s)
    return n
end

--- Classify an ISP name: returns is_tor, class ("vpn" | "datacenter" | nil).
local function isp_class(isp)
    local low = (isp or ""):lower()
    if low:find("tor", 1, true) then
        return true, nil
    end
    if low:find("vpn", 1, true) or low:find("proxy", 1, true) then
        return false, "vpn"
    end
    if low:find("hosting", 1, true) or low:find("cloud", 1, true)
        or low:find("data.?center") or low:find("colo", 1, true)
        or low:find("amazon", 1, true) or low:find("google", 1, true)
        or low:find("digitalocean", 1, true) or low:find("ovh", 1, true)
        or low:find("hetzner", 1, true) or low:find("microsoft", 1, true) then
        return false, "datacenter"
    end
    return false, nil
end

--- Cached per-IP facts: { asn = n|false, isp = string, isp_tor = bool, isp_class = str|false }.
local function ipinfo(ip)
    local info = ipinfo_cache:get(ip)
    if info then
        return info
    end
    local mm_ready = maxminddb and maxminddb.initted and maxminddb.initted()
    -- traits.autonomous_system_number via geo_lookup's narrow mmdb read (shared
    -- per-IP LRU, no full-record decode). The dbip mmdb has no top-level or
    -- camelCase ASN field, so this is what the old full lookup() returned.
    local asn
    if mm_ready then
        asn = normalize_asn(geo_lookup.asn(ip))
    end
    local isp = select(3, geo_lookup.get(ip)) or ""
    local is_tor, cls = isp_class(isp)
    info = {
        asn = asn or false,
        isp = isp,
        isp_tor = is_tor,
        isp_class = cls or false,
    }
    -- Do not pin "no data" while the mmdb is still loading.
    if mm_ready then
        ipinfo_cache:set(ip, info, IPINFO_TTL)
    end
    return info
end

local function lookup_asn(ip)
    return ipinfo(ip).asn or nil
end

local function provider_label(ip)
    local info = ipinfo(ip)
    local asn = info.asn
    if asn and asn > 0 then
        return "AS" .. tostring(asn)
    end
    local isp = info.isp
    if isp and isp ~= "-" and isp ~= "" then
        return isp
    end
    return "unknown"
end

local function nettype_of(ip, asn)
    local info = ipinfo(ip)
    if info.isp_tor then
        return "tor"
    end
    local d = dict()
    if d and d:get("tor:" .. ip) then
        return "tor"
    end
    if asn and asn > 0 and d and d:get("vpn_asn:" .. tostring(asn)) then
        return "vpn"
    end
    if asn and asn > 0 and d and d:get("dc_asn:" .. tostring(asn)) then
        return "datacenter"
    end
    return info.isp_class or nil
end

local function add_ban(ip, ttl, reason, site_id)
    ttl = tonumber(ttl) or 3600
    if ttl < 1 then
        ttl = 60
    end
    -- all sites for feed/trap style bans when site_id nil; else site-scoped
    local acl_access = require "resty.acl_access"
    if acl_access.add_temporaryblacklist then
        acl_access.add_temporaryblacklist(
            "shield",
            ip,
            "^/",
            reason or "shield",
            ttl,
            site_id == nil
        )
    else
        temp_blacklist.on_entry_added({
            ip = ip,
            url = "^/",
            blocked_at = tostring(ngx.time()),
            ttl = ttl,
            trigger_rule = reason or "shield",
            site_id = site_id,
        })
    end
end

local function refuse(site_id, decision, status, opts)
    opts = opts or {}
    local ip = ngx.var.remote_addr or ""
    shield_decisions.decision(site_id, decision, {
        ip = ip,
        -- Only the Xtream profile knows what a "user" is; callers pass it.
        username = opts.username,
        dry_run = opts.dry_run,
        path = opts.path,
        detail = opts.detail,
    })
    if opts.dry_run then
        return false
    end
    ngx.var.acl_blocked = 1
    ngx.var.acl_rule_id = "shield:" .. tostring(decision)
    ngx.var.acl_ret = decision
    local acl_access = require "resty.acl_access"
    if acl_access.mark_blocked then
        -- Also sets $waf_rule_type / $waf_rule_id.
        acl_access.mark_blocked(site_id ~= 0 and site_id or nil, "shield-" .. tostring(decision), nil)
    else
        ngx.var.waf_rule_type = "shield-" .. tostring(decision)
    end
    if opts.ban_ttl and opts.ban_ttl > 0 then
        add_ban(ip, opts.ban_ttl, decision, site_id)
    end
    if status == 503 then
        ngx.status = 503
        ngx.header["Content-Type"] = "text/plain; charset=utf-8"
        ngx.say(opts.message or "Service temporarily unavailable")
        return ngx.exit(503)
    end
    return ngx.exit(status or 444)
end

local function filter_match(f)
    local field = f.matchField or "user_agent"
    local op = f.matchOp or "contains"
    local want = f.matchValue or ""
    local hay = ""
    if field == "user_agent" then
        hay = ngx.var.http_user_agent or ""
    elseif field == "referrer" then
        hay = ngx.var.http_referer or ""
    elseif field == "path" then
        hay = ngx.var.uri or ""
    elseif field == "query" then
        hay = ngx.var.args or ""
    elseif field == "method" then
        hay = ngx.req.get_method() or ""
    elseif field == "empty_ua" then
        hay = ngx.var.http_user_agent or ""
        op = "empty"
    end

    if op == "empty" then
        return hay == nil or hay == ""
    elseif op == "equals" then
        return hay == want
    elseif op == "contains" then
        return want ~= "" and hay:find(want, 1, true) ~= nil
    elseif op == "regex" then
        if want == "" then
            return false
        end
        local ok, m = pcall(ngx.re.find, hay, want, "jo")
        return ok and m ~= nil
    end
    return false
end

--- Epoch seconds for an expiry the panel sent: a number, a numeric string or
--- an RFC 3339 time ("2026-12-08T10:00:00Z", "...+03:00", fractions allowed).
--- nil when it cannot be read.
local function to_epoch(v)
    if v == nil or v == "" or v == ngx.null then
        return nil
    end
    local n = tonumber(v)
    if n then
        return n
    end
    if type(v) ~= "string" then
        return nil
    end
    local y, mo, d, h, mi, sec, rest = v:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)[Tt ](%d%d):(%d%d):(%d%d)(.*)$")
    if not y then
        return nil
    end
    y, mo, d = tonumber(y), tonumber(mo), tonumber(d)
    -- days from civil (proleptic Gregorian), UTC
    local yy = mo <= 2 and y - 1 or y
    local era = math.floor(yy / 400)
    local yoe = yy - era * 400
    local mp = (mo + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    local days = era * 146097 + doe - 719468
    local t = days * 86400 + tonumber(h) * 3600 + tonumber(mi) * 60 + tonumber(sec)
    rest = (rest or ""):gsub("^%.%d+", "")
    if rest == "" or rest == "Z" or rest == "z" then
        return t
    end
    local sign, oh, om = rest:match("^([%+%-])(%d%d):?(%d%d)$")
    if not sign then
        return nil
    end
    local off = tonumber(oh) * 3600 + tonumber(om) * 60
    return sign == "+" and t - off or t + off
end
_M._to_epoch = to_epoch

local function user_blocked(doc, username)
    if not username then
        return false
    end
    local now = ngx.time()
    for _, b in ipairs(doc.user_blocks or {}) do
        if b.username == username then
            if b.permanent then
                return true, "permanent"
            end
            local exp = b.expiresAt
            if exp == nil or exp == "" or exp == ngx.null then
                return true, "block"
            end
            local exp_n = to_epoch(exp)
            -- An unreadable expiry keeps the block (fail closed), an expired one ends it.
            if not exp_n or exp_n > now then
                return true, "block"
            end
        end
    end
    for _, c in ipairs(doc.closed_users or {}) do
        if c.username == username then
            local st = tostring(c.status or "closed"):lower()
            if st == "permanent" or st == "closed" then
                local opens = c.opensAt
                if st == "permanent" then
                    return true, "permanent"
                end
                if opens == nil or opens == "" or opens == ngx.null then
                    return true, "closed"
                end
                local opens_n = to_epoch(opens)
                if not opens_n or opens_n > now then
                    return true, "closed"
                end
            end
        end
    end
    return false
end

local function track_rate(site_id, ip, settings)
    local d = dict()
    if not d then
        return false
    end
    local minute = math.floor(ngx.time() / 60)
    local key = "api:" .. site_id .. ":" .. ip .. ":" .. minute
    local n = d:incr(key, 1, 0, 120)
    local limit = tonumber(settings.apiLimitPerIpMinute) or 120
    if n and n > limit then
        -- auto-ban counter
        local win = tonumber(settings.autoBanWindowMinutes) or 5
        local hits = tonumber(settings.autoBanHits) or 30
        local bkey = "ab:" .. site_id .. ":" .. ip
        local bn = d:incr(bkey, 1, 0, win * 60)
        if bn and bn >= hits then
            local ttl = (tonumber(settings.autoBanDurationMinutes) or 60) * 60
            return true, true, ttl
        end
        return true, false, 0
    end
    return false, false, 0
end

local function username_in_closed_list(closed_users, username)
    if not username or type(closed_users) ~= "table" then
        return false
    end
    for _, c in ipairs(closed_users) do
        if c.username == username then
            local st = tostring(c.status or "closed"):lower()
            if st == "closed" or st == "permanent" then
                return true
            end
        end
    end
    return false
end

local function sharing_check(site_id, username, ip, settings, closed_users)
    local d = dict()
    if not d or not username then
        return
    end
    local close_key = "sh:closed:" .. site_id .. ":" .. username

    -- Panel reopen omits the user from closed_users; clear local auto-close mark.
    if not username_in_closed_list(closed_users, username) then
        d:delete(close_key)
    end

    local win = (tonumber(settings.sharingWindowMinutes) or 60) * 60
    local asn_label = provider_label(ip)
    local ip_key = "sh:ip:" .. site_id .. ":" .. username .. ":" .. ip
    local pr_key = "sh:pr:" .. site_id .. ":" .. username .. ":" .. asn_label
    local added_ip = d:add(ip_key, 1, win)
    local added_pr = d:add(pr_key, 1, win)
    local ip_count_key = "sh:ipc:" .. site_id .. ":" .. username
    local pr_count_key = "sh:prc:" .. site_id .. ":" .. username
    local ip_count = d:get(ip_count_key) or 0
    local pr_count = d:get(pr_count_key) or 0
    if added_ip then
        ip_count = d:incr(ip_count_key, 1, 0, win) or (ip_count + 1)
    end
    if added_pr then
        pr_count = d:incr(pr_count_key, 1, 0, win) or (pr_count + 1)
    end

    local close_ips = tonumber(settings.sharingCloseIps) or 5
    local close_pr = tonumber(settings.sharingCloseProviders) or 3
    local alert_ips = tonumber(settings.sharingAlertIps) or 3
    local alert_pr = tonumber(settings.sharingAlertProviders) or 2

    if ip_count >= close_ips or pr_count >= close_pr then
        local hours = tonumber(settings.sharingCloseHours) or 24
        if d:add(close_key, ngx.time() + hours * 3600, hours * 3600) then
            shield_decisions.sharing(site_id, {
                username = username,
                kind = "close",
                ip_count = ip_count,
                provider_count = pr_count,
                ips = { ip },
                providers = { asn_label },
                detail = "auto-close",
            })
        end
        return "close"
    end

    if ip_count >= alert_ips or pr_count >= alert_pr then
        local alert_key = "sh:alert:" .. site_id .. ":" .. username
        if d:add(alert_key, 1, 300) then
            shield_decisions.sharing(site_id, {
                username = username,
                kind = "alert",
                ip_count = ip_count,
                provider_count = pr_count,
                ips = { ip },
                providers = { asn_label },
                detail = "threshold",
            })
        end
    end

    -- Local mark bridges the gap until panel pushes closed_users.
    -- After reopen push (user omitted), the delete above clears this.
    local until_ts = d:get(close_key)
    if until_ts and tonumber(until_ts) and tonumber(until_ts) > ngx.time() then
        return "close"
    end
end

local function mac_scan_check(site_id, ip, mac, settings)
    local d = dict()
    if not d or not mac then
        return false
    end
    local win = tonumber(settings.macScanWindowSeconds) or 60
    local limit = tonumber(settings.macScanLimit) or 10
    local seen_key = "mac:" .. site_id .. ":" .. ip .. ":" .. mac
    local count_key = "macc:" .. site_id .. ":" .. ip
    if d:add(seen_key, 1, win) then
        local n = d:incr(count_key, 1, 0, win) or 1
        if n > limit then
            local ban = (tonumber(settings.macScanBanMinutes) or 120) * 60
            if d:add("macban:" .. site_id .. ":" .. ip, 1, 60) then
                shield_decisions.mac_scan(site_id, {
                    ip = ip,
                    mac_count = n,
                    detail = "portal mac flood",
                })
            end
            return true, ban, n
        end
    end
    return false
end

--- Stream counter keys must survive cache_manager's ngx.exec (which drops
--- ngx.ctx), so they travel in $shield_st_ip / $shield_st_user (declared with
--- `set` in server_main_acl.conf). ngx.ctx is the fallback for configs that
--- predate those variables.
local function remember_stream_key(var, ctx_field, key)
    if not pcall(function() ngx.var[var] = key end) then
        ngx.ctx[ctx_field] = key
    end
end

local function stream_limit_check(site_id, ip, username, settings)
    local d = dict()
    if not d then
        return false
    end
    local per_ip = tonumber(settings.concurrentStreamsPerIp) or 3
    local per_user = tonumber(settings.concurrentStreamsPerUser) or 3
    local conn = tostring(ngx.var.connection or ngx.worker.pid()) .. ":" .. tostring(ngx.var.connection_requests or 0)
    -- refresh lease keys; count approximate via incr of active markers
    if per_ip > 0 then
        local ik = "st:ip:" .. site_id .. ":" .. ip .. ":" .. conn
        if d:add(ik, 1, 120) then
            local ck = "st:ipc:" .. site_id .. ":" .. ip
            local n = d:incr(ck, 1, 0, 120) or 1
            if n > per_ip then
                -- Undone here; must not be released again in the log phase.
                d:incr(ck, -1, 0, 120)
                return true, "ip"
            end
            remember_stream_key("shield_st_ip", "_shield_stream_ip_key", ck)
        end
    end
    if username and per_user > 0 then
        local uk = "st:u:" .. site_id .. ":" .. username .. ":" .. conn
        if d:add(uk, 1, 120) then
            local ck = "st:uc:" .. site_id .. ":" .. username
            local n = d:incr(ck, 1, 0, 120) or 1
            if n > per_user then
                -- Undone here; must not be released again in the log phase.
                d:incr(ck, -1, 0, 120)
                return true, "user"
            end
            remember_stream_key("shield_st_user", "_shield_stream_user_key", ck)
        end
    end
    return false
end

local function smart_score_and_maybe_ban(site_id, ip, settings, signals)
    local mode = tostring(settings.smartMode or "monitor"):lower()
    if mode == "off" then
        return
    end
    local d = dict()
    if not d then
        return
    end
    local score = 0
    if signals.flood then score = score + 40 end
    if signals.errors then score = score + 25 end
    if signals.failed_login then score = score + 30 end
    if signals.ua_churn then score = score + 20 end
    if signals.scan then score = score + 35 end
    if signals.mac then score = score + 35 end
    if score < 50 then
        return
    end
    shield_decisions.decision(site_id, "smart", {
        ip = ip,
        dry_run = mode ~= "on",
        detail = "score=" .. tostring(score),
    })
    if mode ~= "on" then
        return
    end
    local off_key = "smart:off:" .. ip
    local offenses = (d:get(off_key) or 0) + 1
    d:set(off_key, offenses, 86400)
    local ttl = SMART_LADDER[math.min(offenses, #SMART_LADDER)]
    add_ban(ip, ttl, "smart", site_id)
end

--- Main access-phase entry. Returns true if request was refused (exited).
function _M.run(site_id, opts)
    opts = opts or {}
    local whitelisted = opts.whitelisted and true or false
    local ip = ngx.var.remote_addr or ""
    if ip == "" then
        return false
    end

    -- Unknown Host / bare IP → site_id is nil; never concatenate nil into shm keys.
    site_id = tonumber(site_id) or 0

    -- Fleet feed deny (before per-site rules)
    if ip_in_feeds(ip) then
        refuse(site_id, "ban", 444, { detail = "shared bad-ip feed", ban_ttl = 86400 })
        return true
    end

    local host = ngx.var.http_host or ngx.var.host or ""
    -- No site mapping: still stop bare-IP access and scanner traps (product default).
    if site_id == 0 then
        if host_is_ip_literal(host) then
            refuse(0, "direct_ip", 444, { detail = host })
            return true
        end
        -- A trap path on an unknown host is refused, but not banned: with no
        -- site the ban would apply to every site on this edge.
        local uri0 = ngx.var.request_uri or ngx.var.uri or ""
        local ok0, m0 = pcall(ngx.re.find, uri0, TRAP_RE, "jo")
        if ok0 and m0 then
            refuse(0, "trap", 444, { detail = "trap path" })
            return true
        end
        return false
    end

    local doc = shield_config.get(site_id)
    local settings = doc.settings or {}
    -- Shield add-on with the Xtream profile (the only profile so far).
    local xtream = settings.enabled == true and (settings.profile or "xtream") == "xtream"

    if whitelisted then
        if not xtream then
            return false
        end
        -- still honour permanent user blocks / closed
        local username = shield_xtream.username()
        local blocked, why = user_blocked(doc, username)
        if blocked then
            refuse(site_id, why == "permanent" and "user_block" or "sharing", 444, {
                username = username,
                detail = why,
            })
            return true
        end
        return false
    end

    -- Access mode
    if settings.maintenanceMode then
        refuse(site_id, "maintenance", 503, {
            message = settings.maintenanceMessage or "Service temporarily unavailable",
        })
        return true
    end
    if settings.whitelistOnly then
        refuse(site_id, "whitelist_only", 444, { detail = "whitelist only" })
        return true
    end

    -- Direct IP
    if settings.denyDirectIp then
        local host = ngx.var.http_host or ngx.var.host or ""
        if host_is_ip_literal(host) then
            refuse(site_id, "direct_ip", 444, { detail = host })
            return true
        end
    end

    -- Scan traps
    local uri = ngx.var.request_uri or ngx.var.uri or ""
    if settings.scanTrapEnabled then
        local ok, m = pcall(ngx.re.find, uri, TRAP_RE, "jo")
        if ok and m then
            local ban = (tonumber(settings.scanTrapBanMinutes) or 120) * 60
            refuse(site_id, "trap", 444, {
                detail = "trap path",
                ban_ttl = ban,
            })
            return true
        end
    end

    -- Attack mode (general rule; on "auto" by default): while the site is
    -- under a flood, new IPs get a much lower request budget.
    do
        local detail, ban_ttl = site_attack.check(site_id, ip, settings)
        if detail then
            refuse(site_id, "attack", 444, { detail = detail, ban_ttl = ban_ttl })
            return true
        end
    end

    -- Rate limit on Xtream API paths
    if xtream and shield_xtream.is_api_path(uri) then
        local over, do_ban, ban_ttl = track_rate(site_id, ip, settings)
        if over then
            if do_ban then
                refuse(site_id, "ban", 444, {
                    detail = "auto-ban rate",
                    ban_ttl = ban_ttl,
                })
            else
                refuse(site_id, "ban", 444, { detail = "api rate limit" })
            end
            return true
        end
    end

    -- Request filters
    for _, f in ipairs(doc.filters or {}) do
        if f.enabled ~= false and filter_match(f) then
            local dry = f.dryRun and true or false
            refuse(site_id, "filter", 444, {
                dry_run = dry,
                detail = tostring(f.name or f.id or "filter"),
            })
            if not dry then
                return true
            end
        end
    end

    -- ASN / nettype: only resolve when a setting consumes it.
    local allow = settings.asnAllow or {}
    local deny = settings.asnDeny or {}
    local has_allow = type(allow) == "table" and #allow > 0
    local has_deny = type(deny) == "table" and next(deny) ~= nil
    local want_ntype = settings.blockVpn or settings.blockTor or settings.blockDatacenter
    local asn
    if has_allow or has_deny or want_ntype then
        asn = lookup_asn(ip)
    end
    if has_allow then
        local ok_asn = false
        for _, a in ipairs(allow) do
            if normalize_asn(a) == asn then
                ok_asn = true
                break
            end
        end
        if not ok_asn then
            refuse(site_id, "asn", 444, { detail = "asn not allowed AS" .. tostring(asn or 0) })
            return true
        end
    end
    if has_deny then
        for _, a in ipairs(deny) do
            if normalize_asn(a) == asn then
                refuse(site_id, "asn", 444, { detail = "asn denied AS" .. tostring(asn or 0) })
                return true
            end
        end
    end

    -- Nettype
    local ntype = want_ntype and nettype_of(ip, asn) or nil
    if ntype == "vpn" and settings.blockVpn then
        refuse(site_id, "nettype", 444, { detail = "vpn" })
        return true
    end
    if ntype == "tor" and settings.blockTor then
        refuse(site_id, "nettype", 444, { detail = "tor" })
        return true
    end
    if ntype == "datacenter" and settings.blockDatacenter then
        refuse(site_id, "nettype", 444, { detail = "datacenter" })
        return true
    end

    -- Smart signals: light UA churn sample (general rule; off by default)
    local d = dict()
    if d and settings.smartMode and settings.smartMode ~= "off" then
        local ua = ngx.var.http_user_agent or ""
        local ua_key = "ua:" .. site_id .. ":" .. ip
        local prev = d:get(ua_key)
        if prev and prev ~= ua and ua ~= "" then
            local churn = d:incr("uac:" .. site_id .. ":" .. ip, 1, 0, 600) or 1
            if churn >= 8 then
                smart_score_and_maybe_ban(site_id, ip, settings, { ua_churn = true })
            end
        end
        -- Skip the shared-dict write when the UA is unchanged (common case).
        if ua ~= "" and prev ~= ua then
            d:set(ua_key, ua, 600)
        end
    end

    if not xtream then
        return false
    end

    local username = shield_xtream.username()

    -- User blocks / closed
    local blocked, why = user_blocked(doc, username)
    if blocked then
        refuse(site_id, why == "permanent" and "user_block" or "sharing", 444, {
            username = username,
            detail = why,
        })
        return true
    end

    -- Sharing
    if settings.sharingEnabled and username then
        local share = sharing_check(
            site_id, username, ip, settings, doc.closed_users or {}
        )
        if share == "close" then
            refuse(site_id, "sharing", 444, {
                username = username,
                detail = "closed for sharing",
            })
            return true
        end
    end

    -- MAC scan
    if settings.macScanEnabled and shield_xtream.is_portal_path(uri) then
        local mac = shield_xtream.mac()
        local hit, ban, n = mac_scan_check(site_id, ip, mac, settings)
        if hit then
            refuse(site_id, "mac_scan", 444, {
                username = username,
                detail = "mac_count=" .. tostring(n),
                ban_ttl = ban,
            })
            smart_score_and_maybe_ban(site_id, ip, settings, { mac = true, scan = true })
            return true
        end
    end

    -- Concurrent streams
    if shield_xtream.is_stream_path(uri) then
        local over, kind = stream_limit_check(site_id, ip, username, settings)
        if over then
            refuse(site_id, "stream_limit", 444, {
                username = username,
                detail = "per_" .. tostring(kind),
            })
            return true
        end
    end

    return false
end

local function get_var(name)
    return ngx.var[name]
end

-- pcall(get_var, ...) rather than a fresh closure per call: FNEW is not
-- JIT-compiled, so the closure aborted every trace through the log phase.
local function take_stream_key(var, ctx_field)
    local ok, v = pcall(get_var, var)
    if ok and v and v ~= "" then
        return v
    end
    return ngx.ctx[ctx_field]
end

function _M.log_stream_release()
    local d = dict()
    if not d then
        return
    end
    local ik = take_stream_key("shield_st_ip", "_shield_stream_ip_key")
    if ik then
        d:incr(ik, -1, 0, 120)
    end
    local uk = take_stream_key("shield_st_user", "_shield_stream_user_key")
    if uk then
        d:incr(uk, -1, 0, 120)
    end
end

return _M
