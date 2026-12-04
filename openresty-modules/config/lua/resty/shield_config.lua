-- Per-site Proxy Shield config (Redis shield:{site_id}) with L1 cache + pub/sub.
local ngx = ngx
local cjson = require "cjson.safe"
local redis = require "resty.redis"

local _M = { _VERSION = "1.0.0" }

local REDIS_SOCK = "unix:/tmp/redis.sock"
local CHANNEL = "shield:updates"
local FEEDS_KEY = "shield:feeds:cidrs"
local L1_TTL = 2
local SHM_NAME = "shield_cfg"

local DEFAULT_SETTINGS = {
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
    smartMode = "monitor",
    blockVpn = false,
    blockTor = false,
    blockDatacenter = false,
    asnAllow = {},
    asnDeny = {},
    denyDirectIp = false,
    scanTrapEnabled = true,
    scanTrapBanMinutes = 120,
}

local l1 = {} -- [site_id] = { at=, doc= }
local feed_cidrs = nil
local feed_at = 0
local started = false

local function shm()
    return ngx.shared[SHM_NAME]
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

local function invalidate(site_id)
    if site_id then
        l1[tostring(site_id)] = nil
        local dict = shm()
        if dict then
            dict:delete("s:" .. tostring(site_id))
        end
    else
        l1 = {}
        feed_cidrs = nil
        feed_at = 0
    end
end

function _M.get(site_id)
    if not site_id then
        return normalize_doc(nil)
    end
    local sid = tostring(site_id)
    local now = ngx.now()
    local cached = l1[sid]
    if cached and (now - cached.at) < L1_TTL then
        return cached.doc
    end

    local dict = shm()
    if dict then
        local raw = dict:get("s:" .. sid)
        if raw then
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
            dict:set("s:" .. sid, enc, 30)
        end
    end
    return doc
end

function _M.settings(site_id)
    return _M.get(site_id).settings
end

function _M.feed_cidrs()
    local now = ngx.now()
    if feed_cidrs and (now - feed_at) < 30 then
        return feed_cidrs
    end
    local red = get_redis(500)
    if not red then
        return feed_cidrs or {}
    end
    local raw = red:get(FEEDS_KEY)
    red:set_keepalive(10000, 100)
    local list = {}
    if raw and raw ~= ngx.null and raw ~= "" then
        local obj = cjson.decode(raw)
        if type(obj) == "table" and type(obj.cidrs) == "table" then
            list = obj.cidrs
        end
    end
    feed_cidrs = list
    feed_at = now
    return list
end

local function subscriber(premature)
    if premature then
        return
    end
    while true do
        local red, err = get_redis(0)
        if not red then
            ngx.log(ngx.ERR, "shield_config: redis connect failed: ", tostring(err))
            ngx.sleep(2)
        else
            red:set_timeout(0)
            local ok, serr = red:subscribe(CHANNEL)
            if not ok then
                ngx.log(ngx.ERR, "shield_config: subscribe failed: ", tostring(serr))
                red:close()
                ngx.sleep(2)
            else
                ngx.log(ngx.INFO, "shield_config: subscribed to ", CHANNEL)
                while true do
                    local msg, rerr = red:read_reply()
                    if not msg then
                        if rerr and rerr ~= "timeout" then
                            ngx.log(ngx.WARN, "shield_config: read_reply: ", tostring(rerr))
                            break
                        end
                    elseif type(msg) == "table" and msg[1] == "message" then
                        local payload = tostring(msg[3] or "")
                        local sid = payload:match("^shield:(%d+)$")
                            or payload:match("^shield_deleted:(%d+)$")
                        if sid then
                            invalidate(sid)
                        elseif payload == FEEDS_KEY then
                            feed_cidrs = nil
                            feed_at = 0
                        else
                            invalidate(nil)
                        end
                    end
                end
                red:close()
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
