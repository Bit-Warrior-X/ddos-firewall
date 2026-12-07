-- Per-site Proxy Shield config (Redis shield:{site_id}) with L1 cache + pub/sub.
local ngx = ngx
local cjson = require "cjson.safe"
local redis = require "resty.redis"
local site_resolver = require "resty.site_resolver"

local _M = { _VERSION = "1.0.0" }

local REDIS_SOCK = "unix:/tmp/redis.sock"
local CHANNEL = "shield:updates"
local FEEDS_KEY = "shield:feeds:cidrs"
local L1_TTL = 2
local SHM_NAME = "shield_cfg"

-- Shield is an opt-in add-on: `enabled` turns on the profile's application
-- checks (Xtream: user blocks, sharing, MAC scans, stream and API limits). The
-- general rules (access mode, direct IP, traps, filters, ASN / nettype, smart)
-- apply to every site and are all off until the site turns them on.
local DEFAULT_SETTINGS = {
    enabled = false,
    profile = "xtream",
    tier = "full",
    attackMode = "auto",
    attackThresholdRpm = 3000,
    attackMultiple = 5,
    whitelistOnly = false,
    maintenanceMode = false,
    maintenanceMessage = "Service temporarily unavailable",
    apiLimitPerIpMinute = 120,
    concurrentStreamsPerIp = 3,
    concurrentStreamsPerUser = 3,
    autoBanHits = 30,
    autoBanWindowMinutes = 5,
    autoBanDurationMinutes = 60,
    sharingEnabled = true,
    sharingAlertIps = 3,
    sharingAlertProviders = 2,
    sharingCloseIps = 5,
    sharingCloseProviders = 3,
    sharingCloseHours = 24,
    sharingMaxReopen = 2,
    sharingWindowMinutes = 60,
    macScanEnabled = true,
    macScanLimit = 10,
    macScanWindowSeconds = 60,
    macScanBanMinutes = 120,
    smartMode = "off",
    blockVpn = false,
    blockTor = false,
    blockDatacenter = false,
    asnAllow = {},
    asnDeny = {},
    denyDirectIp = false,
    scanTrapEnabled = false,
    scanTrapBanMinutes = 120,
}

local l1 = {} -- [site_id] = { at=, doc= }
local feed_cidrs = nil
local feed_at = 0
local started = false

-- Only the subscribing worker hears shield:updates. It bumps these shm
-- counters; every worker compares VER_KEY with the value it last saw (one shm
-- get per VER_CHECK_INTERVAL at most) and drops its L1 / feed cache when it moved.
--   VER_KEY      : any invalidation (site, all, feeds). The shm copy of a doc
--                  carries the version it was loaded under (as its flags) and
--                  is ignored once the version moves on, so a load that raced
--                  an update can never put an older doc back.
--   FEED_VER_KEY : feeds changed
local VER_KEY = "cfgv:ver"
local FEED_VER_KEY = "cfgv:feed"
local VER_CHECK_INTERVAL = 0.01
local seen_ver, seen_feed = nil, nil
local ver_checked_at = -1

local function shm()
    return ngx.shared[SHM_NAME]
end

--- Drop this worker's caches if another worker published an invalidation.
--- Returns the current version (nil without the dict).
local function sync_version(dict, now)
    if now - ver_checked_at < VER_CHECK_INTERVAL and now >= ver_checked_at then
        return seen_ver
    end
    ver_checked_at = now
    local ver = dict:get(VER_KEY) or 0
    if ver ~= seen_ver then
        local first = seen_ver == nil
        seen_ver = ver
        l1 = {}
        local fv = dict:get(FEED_VER_KEY) or 0
        if fv ~= seen_feed then
            if not first then
                feed_cidrs = nil
                feed_at = 0
            end
            seen_feed = fv
        end
    end
    return ver
end

local function get_redis(timeout)
    local red = redis:new()
    red:set_timeout(timeout or 1000)
    local ok, err = red:connect(REDIS_SOCK, { pool = "athens_redis_db0" })
    if not ok then
        return nil, err
    end
    return red
end

local function merge_settings(raw)
    local s = {}
    for k, v in pairs(DEFAULT_SETTINGS) do
        s[k] = v
    end
    if type(raw) ~= "table" then
        return s
    end
    for k, v in pairs(raw) do
        if DEFAULT_SETTINGS[k] ~= nil then
            s[k] = v
        end
    end
    return s
end

local function normalize_doc(doc)
    if type(doc) ~= "table" then
        doc = {}
    end
    return {
        settings = merge_settings(doc.settings),
        filters = type(doc.filters) == "table" and doc.filters or {},
        user_blocks = type(doc.user_blocks) == "table" and doc.user_blocks or {},
        closed_users = type(doc.closed_users) == "table" and doc.closed_users or {},
        updated_at = tonumber(doc.updated_at) or 0,
    }
end

local function load_site(site_id)
    local red, err = get_redis(500)
    if not red then
        return nil, err
    end
    local raw, gerr = red:get("shield:" .. tostring(site_id))
    red:set_keepalive(10000, 100)
    if gerr then
        return nil, gerr
    end
    if not raw or raw == ngx.null or raw == "" then
        return normalize_doc(nil)
    end
    local doc = cjson.decode(raw)
    return normalize_doc(doc)
end

--- Invalidate one site's doc (site_id), every doc (nil), or the feed list
--- ("feeds"), in all workers. Callable from any worker. A version bump retires
--- every cached doc (each is reloaded from Redis once); updates are rare.
local function invalidate(site_id)
    local dict = shm()
    if site_id == "feeds" then
        feed_cidrs = nil
        feed_at = 0
        if dict then
            dict:incr(FEED_VER_KEY, 1, 0)
        end
    elseif site_id then
        l1[tostring(site_id)] = nil
    else
        l1 = {}
    end
    if dict then
        dict:incr(VER_KEY, 1, 0)
        ver_checked_at = -1
    end
end

function _M.get(site_id)
    if not site_id then
        return normalize_doc(nil)
    end
    local sid = tostring(site_id)
    local now = ngx.now()
    local dict = shm()
    local ver
    if dict then
        ver = sync_version(dict, now)
    end
    local cached = l1[sid]
    if cached and (now - cached.at) < L1_TTL then
        return cached.doc
    end

    if dict then
        local raw, flags = dict:get("s:" .. sid)
        if raw and (flags or 0) == ver then  -- flags 0 is returned as nil
            local doc = cjson.decode(raw)
            if doc then
                doc = normalize_doc(doc)
                l1[sid] = { at = now, doc = doc }
                return doc
            end
        end
    end

    local doc = load_site(site_id)
    if not doc then
        doc = normalize_doc(nil)
    end
    l1[sid] = { at = now, doc = doc }
    if dict then
        local enc = cjson.encode(doc)
        if enc then
            dict:set("s:" .. sid, enc, 30, ver)
        end
    end
    return doc
end

function _M.settings(site_id)
    return _M.get(site_id).settings
end

--- Parse "a.b.c.d" / "a.b.c.d/n" into an inclusive [lo, hi] IPv4 range
--- (host bits of the network are ignored, as the old mask compare did).
local function parse_cidr(cidr)
    if type(cidr) ~= "string" then
        return nil
    end
    local a, b, c, d, prefix = cidr:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)/(%d+)$")
    if not a then
        a, b, c, d = cidr:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
        if not a then
            return nil
        end
        prefix = ""
    end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then
        return nil
    end
    local n = a * 16777216 + b * 65536 + c * 256 + d
    if prefix == "" then
        return n, n
    end
    prefix = tonumber(prefix)
    if not prefix or prefix > 32 then
        return nil
    end
    local size = 2 ^ (32 - prefix)
    local lo = n - (n % size)
    return lo, lo + size - 1
end

--- Sorted, merged range list: { los = {...}, his = {...}, n = count }.
local function build_ranges(list)
    local tmp = {}
    for i = 1, #list do
        local lo, hi = parse_cidr(list[i])
        if lo then
            tmp[#tmp + 1] = { lo, hi }
        end
    end
    table.sort(tmp, function(x, y) return x[1] < y[1] end)
    local los, his, n = {}, {}, 0
    for i = 1, #tmp do
        local lo, hi = tmp[i][1], tmp[i][2]
        if n > 0 and lo <= his[n] + 1 then
            if hi > his[n] then
                his[n] = hi
            end
        else
            n = n + 1
            los[n] = lo
            his[n] = hi
        end
    end
    return { los = los, his = his, n = n }
end

local EMPTY_RANGES = { los = {}, his = {}, n = 0 }
local FEED_POLL = 300
local feed_ranges = EMPTY_RANGES
local feed_count = 0
-- Last applied payload: an unchanged feed (the common case on every poll)
-- skips the JSON decode + CIDR parse + sort (~25ms for the ~85KB live feed).
local feed_raw, feed_list

--- Refresh at most once per FEED_TTL per worker: feed_at moves forward before
--- the Redis call (no stampede from concurrent requests), the shared circuit
--- breaker is honoured, and the last good list is kept on any failure.
local function refresh_feeds()
    local now = ngx.now()
    local dict = shm()
    if dict then
        sync_version(dict, now)
    end
    -- Feed changes arrive as a shield:updates invalidation; this poll is only a
    -- safety net for a missed message, so it runs every FEED_POLL seconds
    -- (it used to fetch the ~85KB list every 30s in every worker).
    if feed_cidrs and (now - feed_at) < FEED_POLL then
        return
    end
    feed_at = now
    if not feed_cidrs then
        -- First load / invalidated: serve the previous parse until a fetch succeeds.
        feed_cidrs = {}
    end
    if site_resolver.redis_down() then
        return
    end
    local red, err = get_redis(500)
    if not red then
        site_resolver.mark_redis_down(err)
        return
    end
    local raw, gerr = red:get(FEEDS_KEY)
    if gerr then
        red:close()
        return
    end
    red:set_keepalive(10000, 100)
    if raw == ngx.null then
        raw = nil
    end
    if feed_list and raw == feed_raw then
        feed_cidrs = feed_list
        return
    end
    local list = {}
    if raw and raw ~= "" then
        local obj = cjson.decode(raw)
        if type(obj) == "table" and type(obj.cidrs) == "table" then
            list = obj.cidrs
        else
            -- Corrupt payload: keep the last good list.
            return
        end
    end
    feed_cidrs = list
    feed_count = #list
    feed_ranges = feed_count > 0 and build_ranges(list) or EMPTY_RANGES
    feed_raw, feed_list = raw, list
end

function _M.feed_cidrs()
    refresh_feeds()
    return feed_cidrs
end

--- Pre-parsed feed ranges plus the raw entry count (for the L7 size cap).
function _M.feed_ranges()
    refresh_feeds()
    return feed_ranges, feed_count
end

--- Binary search an IPv4 integer in a ranges table from feed_ranges().
function _M.ranges_contain(ranges, ip_int)
    local los, his = ranges.los, ranges.his
    local lo, hi = 1, ranges.n
    while lo <= hi do
        local mid = math.floor((lo + hi) / 2)
        if ip_int < los[mid] then
            hi = mid - 1
        elseif ip_int > his[mid] then
            lo = mid + 1
        else
            return true
        end
    end
    return false
end

_M._parse_cidr = parse_cidr
_M._build_ranges = build_ranges

local function subscriber(premature)
    if premature then
        return
    end
    -- Graceful shutdown must be able to end this timer: never block forever and
    -- stop looping once the worker is exiting (it used to spin on "closed").
    local exiting = ngx.worker.exiting
    local leader = require "resty.leader"
    while not exiting() do
        local red, err = get_redis(0)
        if not red then
            ngx.log(ngx.ERR, "shield_config: redis connect failed: ", tostring(err))
            leader.sleep(2)
        else
            red:set_timeout(leader.SUB_READ_TIMEOUT)
            local ok, serr = red:subscribe(CHANNEL)
            if not ok then
                ngx.log(ngx.ERR, "shield_config: subscribe failed: ", tostring(serr))
                red:close()
                leader.sleep(2)
            else
                ngx.log(ngx.INFO, "shield_config: subscribed to ", CHANNEL)
                -- Updates published while unsubscribed (startup, reload,
                -- reconnect) were missed: drop every cached doc and the feeds.
                invalidate(nil)
                invalidate("feeds")
                while not exiting() do
                    local msg, rerr = red:read_reply()
                    if not msg then
                        if rerr and rerr ~= "timeout" then
                            if not exiting() then
                                ngx.log(ngx.WARN, "shield_config: read_reply: ", tostring(rerr))
                            end
                            break
                        end
                    elseif type(msg) == "table" and msg[1] == "message" then
                        local payload = tostring(msg[3] or "")
                        local sid = payload:match("^shield:(%d+)$")
                            or payload:match("^shield_deleted:(%d+)$")
                        if sid then
                            invalidate(sid)
                        elseif payload == FEEDS_KEY then
                            invalidate("feeds")
                        else
                            invalidate(nil)
                        end
                    end
                end
                red:close()
                leader.sleep(1)  -- no tight reconnect loop after an error
            end
        end
    end
end

function _M.start()
    if started then
        return
    end
    if ngx.worker.id() ~= 0 then
        return
    end
    started = true
    local ok, err = ngx.timer.at(0, subscriber)
    if not ok then
        ngx.log(ngx.ERR, "shield_config: start failed: ", tostring(err))
    end
end

_M.DEFAULT_SETTINGS = DEFAULT_SETTINGS
_M.invalidate = invalidate

return _M
