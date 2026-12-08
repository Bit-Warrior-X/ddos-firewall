-- Resolve request Host to site_id via Redis domain:{host} mapping.
-- Also helpers to enumerate site→domains for ACL merging.
--
-- Panel often stores domain keys as "host:port" (e.g. xstream.wtf:8080).
-- Lookups try "host:port" first so :80 / :2052 / :8080 do not collide when
-- the Host header is bare "xstream.wtf".
--
-- One worker (resty.leader "domain_map") rebuilds the full domain:* map every
-- REFRESH_SEC and publishes it into the site_resolver dict: the JSON
-- site→hosts map plus one "d:{name}" = site_id entry per domain key. Once a
-- complete map exists it is authoritative: request-time lookups are pure
-- shared-dict reads and an unknown Host never reaches Redis. Before the first
-- build (or if the dict ran out of room) lookups fall back to Redis GETs, with
-- misses negative-cached per worker.

local redis = require "resty.redis"
local cjson = require "cjson.safe"
local lrucache = require "resty.lrucache"
local ngx = ngx

local _M = { _VERSION = "1.2.0" }

local REDIS_SOCK = "unix:/tmp/redis.sock"
local SHM_NAME = "site_resolver"
local REFRESH_SEC = 5

-- Published domain map (written by refresh_domain_map, no TTL).
local DOMAIN_MAP_KEY = "domain_map"
local MAP_GEN_KEY = "domain_map_gen"     -- bumped only when the map changes; presence = map built
local MAP_HASH_KEY = "domain_map_hash"   -- md5 of the canonical name=site list
local MAP_AT_KEY = "domain_map_at"       -- start time of the last successful build
local MAP_PARTIAL_KEY = "domain_map_partial" -- some d: entries did not fit: not authoritative
local MAP_LOCK_KEY = "domain_map_lock"
local NAME_PREFIX = "d:"

-- Redis fallback cache (only used while no complete map exists).
local FALLBACK_TTL = 5
local STALE_PREFIX = "stale:"
local STALE_ID_TTL = 3600
local NEG_TTL = 5
local neg_cache = lrucache.new(4096)
-- Bumped by invalidate_domain_cache(); a per-worker miss only counts while the
-- epoch it was cached under is current, so one worker's invalidation (the ACL
-- subscriber runs in a single worker) clears every worker's misses.
local NEG_EPOCH_KEY = "neg_epoch"

local function neg_epoch(dict)
    return dict and dict:get(NEG_EPOCH_KEY) or 0
end

-- Shared Redis circuit breaker: while open, hot paths skip Redis entirely.
local BREAKER_KEY = "redis_down"
local BREAKER_TTL = 2

-- Per-worker decoded copy of DOMAIN_MAP_KEY, keyed by MAP_GEN_KEY.
local l1_map, l1_gen

--- True while the shared Redis circuit breaker is open.
function _M.redis_down()
    local dict = ngx.shared[SHM_NAME]
    return dict ~= nil and dict:get(BREAKER_KEY) ~= nil
end

--- Open the breaker for BREAKER_TTL seconds (logs once per open).
function _M.mark_redis_down(err)
    local dict = ngx.shared[SHM_NAME]
    if dict and dict:add(BREAKER_KEY, tostring(err or "error"), BREAKER_TTL) then
        ngx.log(ngx.WARN, "site_resolver: redis circuit open for ", BREAKER_TTL,
            "s: ", tostring(err))
    end
end

local function get_redis(timeout)
    local red = redis:new()
    red:set_timeout(timeout or 500)
    local ok, err = red:connect(REDIS_SOCK, { pool = "athens_redis_db0" })
    if not ok then
        return nil, err
    end
    -- Pools are per-DB, so only a fresh connection needs SELECT.
    if (red:get_reused_times() or 0) == 0 then
        local ok_sel, sel_err = red:select(0)
        if not ok_sel then
            red:close()
            return nil, sel_err or "select_0_failed"
        end
    end
    return red
end

--- DB0 connection from the shared "athens_redis_db0" pool (caller keepalives/closes).
_M.get_redis = get_redis

local function release_redis(red)
    if red then
        pcall(function() red:set_keepalive(10000, 100) end)
    end
end

local function strip_port(host)
    if not host or host == "" then
        return ""
    end
    host = tostring(host)
    -- [ipv6]:port
    local v6 = host:match("^%[(.+)%]")
    if v6 then
        return v6:lower()
    end
    -- hostname:port or ipv4:port — only strip if trailing :digits
    local bare, port = host:match("^(.+):(%d+)$")
    if bare and port then
        return bare:lower()
    end
    return host:lower()
end

local function request_cache_key(host)
    local http_host = tostring(host or ngx.var.http_host or ngx.var.host or "")
    local bare = strip_port(http_host)
    if bare == "" then
        return nil
    end
    local port = tostring(ngx.var.server_port or "")
    -- Port-scoped cache key (bare host alone is unsafe when multiple sites share it).
    return port ~= "" and (bare .. ":" .. port) or bare, bare, port, http_host
end

local function remember(site_id)
    ngx.ctx._site_id_resolved = true
    ngx.ctx._site_id = site_id
    return site_id
end

---------------------------------------------------------------------------
-- Published map
---------------------------------------------------------------------------

--- True when the published map is complete and may answer "not found".
local function map_authoritative(dict)
    return dict:get(MAP_GEN_KEY) ~= nil and dict:get(MAP_PARTIAL_KEY) == nil
end

local function map_get(dict, name)
    if not name or name == "" then
        return nil
    end
    local v = dict:get(NAME_PREFIX .. name)
    return v and tonumber(v) or nil
end

-- Same candidate order as the Redis path: host:port, bare host, raw Host.
local function map_resolve(dict, bare, port, http_host)
    local site_id
    if port ~= "" then
        site_id = map_get(dict, bare .. ":" .. port)
    end
    if not site_id then
        site_id = map_get(dict, bare)
    end
    if not site_id and http_host ~= "" then
        local raw = http_host:lower()
        if raw ~= bare then
            site_id = map_get(dict, raw)
        end
    end
    return site_id
end

--- site_id for an exact domain-key name (e.g. an SNI host), plus whether the
--- answer is authoritative. (nil, false) means "unknown: ask Redis".
function _M.site_for_name(name)
    local dict = ngx.shared[SHM_NAME]
    if not dict or not name or name == "" then
        return nil, false
    end
    local site_id = map_get(dict, name:lower())
    if site_id then
        return site_id, true
    end
    return nil, map_authoritative(dict)
end

-- Canonical "name=site" lines, sorted, so the change hash ignores SCAN order.
local function canonical(names)
    local lines = {}
    for name, sid in pairs(names) do
        lines[#lines + 1] = name .. "=" .. sid
    end
    table.sort(lines)
    return table.concat(lines, "\n")
end

local function publish_map(dict, map, names, started)
    if (dict:get(MAP_AT_KEY) or 0) > started then
        -- A build that started later already published fresher data.
        return false
    end
    local hash = ngx.md5(canonical(names))
    local changed = dict:get(MAP_HASH_KEY) ~= hash or dict:get(MAP_PARTIAL_KEY) ~= nil
        or dict:get(MAP_GEN_KEY) == nil
    if changed then
        -- Names present in the previous map, to drop the ones that disappeared.
        local old = {}
        local prev = dict:get(DOMAIN_MAP_KEY)
        local decoded = prev and cjson.decode(prev)
        if type(decoded) == "table" then
            for _, hosts in pairs(decoded) do
                if type(hosts) == "table" then
                    for _, h in ipairs(hosts) do
                        old[h] = true
                    end
                end
            end
        end

        local partial = false
        for name, sid in pairs(names) do
            -- safe_set: evicting another d: entry would turn a real host into "not found".
            local ok = dict:safe_set(NAME_PREFIX .. name, sid, 0)
            if not ok then
                partial = true
            end
            old[name] = nil
        end
        for name in pairs(old) do
            dict:delete(NAME_PREFIX .. name)
        end

        local encoded = cjson.encode(map)
        if not dict:safe_set(DOMAIN_MAP_KEY, encoded, 0) then
            partial = true
            dict:set(DOMAIN_MAP_KEY, encoded, 0)
        end
        if partial then
            ngx.log(ngx.ERR, "site_resolver: '", SHM_NAME, "' dict full; ",
                "falling back to Redis for unmapped hosts")
            dict:set(MAP_PARTIAL_KEY, true, 0)
        else
            dict:delete(MAP_PARTIAL_KEY)
        end
        dict:set(MAP_HASH_KEY, hash, 0)
        dict:incr(MAP_GEN_KEY, 1, 0)
    end
    dict:set(MAP_AT_KEY, started, 0)
    return changed
end

--- SCAN domain:* and publish the map. Returns (map, changed) or (nil, err).
--- Must run where cosockets are allowed.
function _M.refresh_domain_map()
    local dict = ngx.shared[SHM_NAME]
    if _M.redis_down() then
        return nil, "redis circuit open"
    end
    ngx.update_time()
    local started = ngx.now()

    local red, err = get_redis(2000)
    if not red then
        ngx.log(ngx.WARN, "site_resolver: domain map redis failed: ", tostring(err))
        _M.mark_redis_down(err)
        return nil, err
    end

    local map, names = {}, {}
    local cursor = "0"
    repeat
        local res, scan_err = red:scan(cursor, "MATCH", "domain:*", "COUNT", 500)
        if not res or scan_err then
            red:close()
            ngx.log(ngx.WARN, "site_resolver: domain map scan failed: ", tostring(scan_err))
            _M.mark_redis_down(scan_err)
            return nil, scan_err or "scan_failed"
        end
        cursor = res[1]
        local keys = res[2]
        if type(keys) == "table" and #keys > 0 then
            local vals, gerr = red:mget(unpack(keys))
            if not vals or gerr then
                -- A partial map would rebuild ACLs without these sites.
                red:close()
                ngx.log(ngx.WARN, "site_resolver: domain map mget failed: ", tostring(gerr))
                _M.mark_redis_down(gerr)
                return nil, gerr or "mget_failed"
            end
            for i, key in ipairs(keys) do
                local host = tostring(key):match("^domain:(.+)$")
                local val = vals[i]
                if host and host ~= "" and val and val ~= ngx.null and val ~= "" then
                    local site_id = tostring(val):match("^%s*(.-)%s*$")
                    if site_id and site_id ~= "" then
                        host = host:lower()
                        local list = map[site_id]
                        if not list then
                            list = {}
                            map[site_id] = list
                        end
                        list[#list + 1] = host
                        names[host] = site_id
                    end
                end
            end
        end
    until cursor == "0"

    release_redis(red)

    local changed = false
    if dict then
        changed = publish_map(dict, map, names, started)
        if changed then
            l1_map, l1_gen = map, dict:get(MAP_GEN_KEY)
            -- Host-scoped WAF rules are built from this map: have
            -- resty.acl_manager rebuild them now that it changed. Bumping
            -- only after publishing means a rebuild never reads the old map
            -- and then counts as current.
            local state = ngx.shared.acl_init_state
            if state then
                state:incr("acl_config_version", 1, 0)
            end
        end
    end
    return map, changed
end

--- Start the single-worker domain map poller (call from init_worker).
function _M.start_refresh()
    require("resty.leader").every("domain_map", REFRESH_SEC, _M.refresh_domain_map, 0)
end

---------------------------------------------------------------------------
-- Redis fallback (no complete map yet)
---------------------------------------------------------------------------

local function cache_get(cache_key)
    local dict = ngx.shared[SHM_NAME]
    if not dict then
        return nil, false
    end
    local cached = dict:get("id:" .. cache_key)
    if cached == nil then
        return nil, false
    end
    if cached == "" then
        return nil, true
    end
    return tonumber(cached), true
end

local function cache_set(cache_key, site_id)
    if not site_id then
        -- Misses live in the per-worker LRU: a random-Host flood must not
        -- evict real hosts from the shared dict.
        if neg_cache then
            neg_cache:set(cache_key, neg_epoch(ngx.shared[SHM_NAME]), NEG_TTL)
        end
        return
    end
    local dict = ngx.shared[SHM_NAME]
    if not dict then
        return
    end
    local val = tostring(site_id)
    dict:set("id:" .. cache_key, val, FALLBACK_TTL)
    dict:set(STALE_PREFIX .. "id:" .. cache_key, val, STALE_ID_TTL)
end

local function stale_get(cache_key)
    local dict = ngx.shared[SHM_NAME]
    if not dict then
        return nil
    end
    local val = dict:get(STALE_PREFIX .. "id:" .. cache_key)
    if val == nil or val == "" then
        return nil
    end
    return tonumber(val)
end

--- Returns (site_id|nil, err). err is set only on Redis errors, not on "not found".
local function redis_get_domain(red, name)
    if not name or name == "" then
        return nil
    end
    local val, err = red:get("domain:" .. name)
    if err then
        return nil, err
    end
    if val and val ~= ngx.null and val ~= "" then
        return tonumber(val)
    end
    return nil
end

--- Like lookup_site_id but never touches Redis (safe in log_by_lua / hot paths).
--- Falls back to the last-known-good mapping.
function _M.lookup_site_id_cached(host)
    if ngx.ctx._site_id_resolved then
        return ngx.ctx._site_id
    end

    local cache_key, bare, port, http_host = request_cache_key(host)
    if not cache_key then
        return nil
    end
    local dict = ngx.shared[SHM_NAME]
    if dict and dict:get(MAP_GEN_KEY) ~= nil then
        local site_id = map_resolve(dict, bare, port, http_host)
        if site_id or dict:get(MAP_PARTIAL_KEY) == nil then
            return site_id
        end
    end
    local cached_id, hit = cache_get(cache_key)
    if hit then
        return cached_id
    end
    return stale_get(cache_key)
end

--- Return site_id (number) for current request Host, or nil.
function _M.lookup_site_id(host)
    if ngx.ctx._site_id_resolved then
        return ngx.ctx._site_id
    end

    local cache_key, bare, port, http_host = request_cache_key(host)
    if not cache_key then
        return remember(nil)
    end

    local dict = ngx.shared[SHM_NAME]
    if dict and dict:get(MAP_GEN_KEY) ~= nil then
        local site_id = map_resolve(dict, bare, port, http_host)
        if site_id or dict:get(MAP_PARTIAL_KEY) == nil then
            return remember(site_id)
        end
    end

    local cached_id, hit = cache_get(cache_key)
    if hit then
        return remember(cached_id)
    end
    if neg_cache then
        local epoch = neg_cache:get(cache_key)
        if epoch ~= nil and epoch == neg_epoch(dict) then
            return remember(nil)
        end
    end

    -- Do not negative-cache Redis failures; serve last-known-good instead.
    if _M.redis_down() then
        return remember(stale_get(cache_key))
    end

    local red, err = get_redis(500)
    if not red then
        _M.mark_redis_down(err)
        return remember(stale_get(cache_key))
    end

    local site_id, gerr
    -- Prefer host:port keys (panel form), then bare host, then raw Host as stored.
    if port ~= "" then
        site_id, gerr = redis_get_domain(red, bare .. ":" .. port)
    end
    if not site_id and not gerr then
        site_id, gerr = redis_get_domain(red, bare)
    end
    if not site_id and not gerr and http_host ~= "" and http_host:lower() ~= bare then
        site_id, gerr = redis_get_domain(red, http_host:lower())
    end

    if gerr then
        red:close()
        _M.mark_redis_down(gerr)
        return remember(stale_get(cache_key))
    end
    release_redis(red)

    cache_set(cache_key, site_id)
    return remember(site_id)
end

--- { [site_id_str] = { "host1", "host2", ... }, ... } from the published map
--- (built on demand before the first poll). Treat the result as read-only.
function _M.list_site_domains()
    local dict = ngx.shared[SHM_NAME]
    if dict then
        local gen = dict:get(MAP_GEN_KEY)
        if gen ~= nil then
            if gen == l1_gen and l1_map then
                return l1_map
            end
            local decoded = cjson.decode(dict:get(DOMAIN_MAP_KEY) or "")
            if type(decoded) == "table" then
                l1_map, l1_gen = decoded, gen
                return decoded
            end
        end
    end

    -- No map published yet (first seconds after start): build it here.
    local ok, map = pcall(_M.refresh_domain_map)
    if ok and type(map) == "table" then
        return map
    end
    -- An empty map would rebuild site-scoped ACLs (incl. anti-CC) with no rules:
    -- prefer any older copy (incl. the pre-1.2 "stale:domain_map").
    if l1_map then
        return l1_map
    end
    local stale = dict and cjson.decode(dict:get("stale:domain_map") or "")
    return type(stale) == "table" and stale or {}
end

local YIELDABLE_PHASES = {
    rewrite = true, access = true, content = true, timer = true,
}

--- Domain keys changed: make the published map reflect Redis before returning,
--- so a caller that re-reads list_site_domains() right after sees the change.
--- Workers handling the same event share one rebuild.
function _M.invalidate_domain_cache()
    local dict = ngx.shared[SHM_NAME]
    if neg_cache then
        neg_cache:flush_all()
    end
    if dict then
        dict:incr(NEG_EPOCH_KEY, 1, 0)
    end
    if not dict or not YIELDABLE_PHASES[ngx.get_phase()] then
        return
    end
    ngx.update_time()
    local asked = ngx.now()
    for _ = 1, 60 do
        if (dict:get(MAP_AT_KEY) or 0) > asked then
            return
        end
        if dict:add(MAP_LOCK_KEY, true, 5) then
            pcall(_M.refresh_domain_map)
            dict:delete(MAP_LOCK_KEY)
            return
        end
        ngx.sleep(0.05)
    end
end

return _M
