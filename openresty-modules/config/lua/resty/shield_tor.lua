-- Tor exit relays for Proxy Shield's Block Tor flag.
--
-- Angelos (core/feed_sync.py) fetches the Tor Project bulk exit list with the
-- other shared feeds and stores it at shield:feeds:tor as
--   {"ips": ["1.2.3.4", "2001:db8::1", ...], "updated_at": <epoch>}
-- Each worker keeps it as a hash set and re-reads Redis at most every POLL
-- seconds, only while a site actually asks (Block Tor on). The list changes
-- hourly at most, so a few minutes of lag is fine and needs no pub/sub.
-- Any Redis or decode failure keeps the last good set.

local ngx = ngx
local cjson = require "cjson.safe"
local redis = require "resty.redis"
local site_resolver = require "resty.site_resolver"

local _M = {}

local REDIS_SOCK = "unix:/tmp/redis.sock"
_M.KEY = "shield:feeds:tor"
_M.POLL = 300
_M.RETRY = 5

local exits = {}
local count = 0
local last_raw
local checked_at = nil

local function refresh()
    local now = ngx.now()
    if checked_at and (now - checked_at) < _M.POLL then
        return
    end
    -- Move forward before the Redis call: concurrent requests in this worker
    -- do not all fetch while one is waiting. A failed read retries after
    -- RETRY seconds, not a whole POLL: right after a reload the set is empty,
    -- and a Redis blip must not leave Block Tor open for five minutes.
    checked_at = now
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
    if type(obj) ~= "table" or type(obj.ips) ~= "table" then
        return
    end
    local set, n = {}, 0
    for _, ip in ipairs(obj.ips) do
        if type(ip) == "string" and not set[ip] then
            set[ip] = true
            n = n + 1
        end
    end
    exits, count, last_raw = set, n, raw
end

--- True when ip (as in ngx.var.remote_addr) is a listed Tor exit.
function _M.is_exit(ip)
    refresh()
    return ip ~= nil and exits[ip] == true
end

--- Number of exits held by this worker (refreshes first).
function _M.count()
    refresh()
    return count
end

--- Tests: forget the cached set and poll time.
function _M._reset()
    exits, count, last_raw, checked_at = {}, 0, nil, nil
end

return _M
