-- VPN and datacenter ASNs for Proxy Shield's Block VPN / Block datacenter.
--
-- Angelos (core/feed_sync.py) fetches the X4BNet lists_vpn ASN lists with the
-- other shared feeds and stores them at shield:feeds:asn as
--   {"vpn": [9009, ...], "dc": [16509, ...], "updated_at": <epoch>}
-- Each worker keeps them as hash sets and re-reads Redis at most every POLL
-- seconds, only while a site asks. Any Redis or decode failure keeps the last
-- good sets. Network-name matching (resty.shield_isp) still applies after
-- these lists, for networks they do not cover.

local ngx = ngx
local cjson = require "cjson.safe"
local redis = require "resty.redis"
local site_resolver = require "resty.site_resolver"

local _M = {}

local REDIS_SOCK = "unix:/tmp/redis.sock"
_M.KEY = "shield:feeds:asn"
_M.POLL = 300
_M.RETRY = 5

local vpn, dc = {}, {}
local last_raw
local checked_at = nil

local function to_set(list)
    local set = {}
    if type(list) ~= "table" then
        return set
    end
    for _, v in ipairs(list) do
        local n = tonumber(v)
        if n and n > 0 then
            set[n] = true
        end
    end
    return set
end

local function refresh()
    local now = ngx.now()
    if checked_at and (now - checked_at) < _M.POLL then
        return
    end
    checked_at = now
    -- A failed read retries after RETRY seconds, not a whole POLL (see
    -- resty.shield_tor).
    local retry_at = now - _M.POLL + _M.RETRY
    if site_resolver.redis_down() then
        checked_at = retry_at
        return
    end
    local red = redis:new()
    red:set_timeout(500)
    local ok, err = red:connect(REDIS_SOCK, { pool = "athens_redis_db0" })
    if not ok then
        site_resolver.mark_redis_down(err)
        checked_at = retry_at
        return
    end
    local raw, gerr = red:get(_M.KEY)
    if gerr then
        red:close()
        checked_at = retry_at
        return
    end
    red:set_keepalive(10000, 100)
    if not raw or raw == ngx.null or raw == "" or raw == last_raw then
        return
    end
    local obj = cjson.decode(raw)
    if type(obj) ~= "table" then
        return
    end
    vpn, dc, last_raw = to_set(obj.vpn), to_set(obj.dc), raw
end

--- "vpn", "datacenter" or nil for an ASN number.
function _M.classify(asn)
    asn = tonumber(asn)
    if not asn or asn <= 0 then
        return nil
    end
    refresh()
    if vpn[asn] then
        return "vpn"
    end
    if dc[asn] then
        return "datacenter"
    end
    return nil
end

--- Tests: forget the cached sets and poll time.
function _M._reset()
    vpn, dc, last_raw, checked_at = {}, {}, nil, nil
end

return _M
