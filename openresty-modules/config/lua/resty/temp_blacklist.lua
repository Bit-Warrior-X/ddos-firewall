-- Temporary blacklist with shm cache and Redis pub/sub sync.
-- Hot path: shm lookup only (never Redis). Entries arrive via pub/sub
-- (temporaryblacklist:added), local adds (acl_access / l7_guard), and a
-- periodic bulk sync of temporaryblacklist:* run by worker 0.

local redis = require "resty.redis"
local cjson = require "cjson.safe"
local site_resolver = require "resty.site_resolver"
local leader = require "resty.leader"
local lrucache = require "resty.lrucache"
local ngx = ngx

local _M = { _VERSION = "1.2.0" }

local REDIS_SOCK = "unix:/tmp/redis.sock"
local SHM_NAME = "temp_blacklist"
local CHANNEL_ADDED = "temporaryblacklist:added"
local SYNC_INTERVAL = 30
local SYNC_SCAN_COUNT = 1000
local SYNC_MGET_BATCH = 200
-- One subscriber per instance (resty.leader): on_entry_added only writes the
-- shared dict, so a subscriber per worker did the same work N times.
local SUB_LEADER = "temp_blacklist_sub"
local SUB_TTL = 15
local SUB_TICK = 5
local SUB_MAX_BACKOFF = 10   -- < SUB_TTL, so a backing-off leader keeps its lease
local subscribing = false
-- Decoded rule lists per worker, keyed by the raw shm string (an update
-- writes a new string, so stale entries simply stop being hit).
local RULES_CACHE_SIZE = 10000
local RULES_CACHE_TTL = 60
local rules_cache = lrucache.new(RULES_CACHE_SIZE)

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

-- Escaped characters acl_access.literal_path_pattern emits (PCRE treats a
-- backslash before any non-alphanumeric as a literal).
local LITERAL_ESCAPED = {}
for ch in ("^$()%.[]*+-?{}|\\"):gmatch(".") do
    LITERAL_ESCAPED[ch] = true
end
local REGEX_META = {}
for ch in ("^$()%.[]*+?{}|\\"):gmatch(".") do
    REGEX_META[ch] = true
end
local LITERAL_SUFFIX = "(\\?|$)"

--- "^<escaped path>(\?|$)" (acl_access auto blocks) -> plain path, else nil.
local function literal_path(pat)
    if pat:byte(1) ~= 94 or #pat < #LITERAL_SUFFIX + 1
        or pat:sub(-#LITERAL_SUFFIX) ~= LITERAL_SUFFIX then
        return nil
    end
    local body = pat:sub(2, -#LITERAL_SUFFIX - 1)
    local out, i, n = {}, 1, #body
    while i <= n do
        local ch = body:sub(i, i)
        if ch == "\\" then
            local nx = body:sub(i + 1, i + 1)
            if not LITERAL_ESCAPED[nx] then
                return nil
            end
            out[#out + 1] = nx
            i = i + 2
        elseif REGEX_META[ch] then
            return nil
        else
            out[#out + 1] = ch
            i = i + 1
        end
    end
    return table.concat(out)
end

--- Precompute how an entry's url pattern is matched.
local function compile_url(url_pat)
    if type(url_pat) ~= "string" or url_pat == "" then
        return "none"
    end
    if url_pat == ".*" then
        return "all"
    end
    if url_pat == "^/" then
        return "slash"
    end
    local path = literal_path(url_pat)
    if path then
        return "lit", path
    end
    return "re"
end

local function match_item(uri, item)
    local kind = item._mk
    if kind == "all" then
        return true
    elseif kind == "slash" then
        return uri:byte(1) == 47
    elseif kind == "lit" then
        local path = item._mp
        local n = #path
        if uri:sub(1, n) ~= path then
            return false
        end
        local nx = uri:byte(n + 1)
        return nx == nil or nx == 63
    elseif kind == "re" then
        -- No "o": per-IP patterns would fill the shared compiled-regex cache.
        local ok, matched = pcall(ngx.re.find, uri, item.url, "j")
        return ok and matched ~= nil
    end
    return false
end

local function entry_applies_to_site(item, site_id)
    local item_site = tonumber(item.site_id)
    if not item_site or item_site == 0 then
        -- L4 / global entries apply to every site.
        return true
    end
    if not site_id then
        return false
    end
    return item_site == tonumber(site_id)
end

--- Seconds left for an entry; nil means no expiry (ttl <= 0).
local function remaining_ttl(item, now)
    local item_ttl = tonumber(item.ttl) or 0
    if item_ttl <= 0 then
        return nil
    end
    local blocked_at = tonumber(item.blocked_at) or 0
    return blocked_at + item_ttl - now
end

local function rules_match(rules, uri, site_id)
    if type(rules) ~= "table" then
        return false
    end
    local now = ngx.time()
    for _, item in ipairs(rules) do
        if type(item) == "table" then
            local left = remaining_ttl(item, now)
            if (left == nil or left > 0)
                and entry_applies_to_site(item, site_id)
                and match_item(uri, item) then
                return true
            end
        end
    end
    return false
end

local function cache_key(ip)
    return "b:" .. ip
end

local function entry_id(item)
    return tostring(item.blocked_at) .. "|" .. tostring(item.url) .. "|" .. tostring(item.site_id)
end

--- Store rules for ip; shm TTL follows the longest-living entry (0 = no expiry).
function _M.cache_rules(ip, rules)
    local dict = shm()
    if not dict or not ip or ip == "" then
        return
    end

    local now = ngx.time()
    local live, ttl, forever = {}, 0, false
    for _, item in ipairs(rules or {}) do
        if type(item) == "table" then
            local left = remaining_ttl(item, now)
            if left == nil then
                forever = true
                live[#live + 1] = item
            elseif left >= 1 then
                live[#live + 1] = item
                if left > ttl then
                    ttl = left
                end
            end
        end
    end

    if #live == 0 then
        dict:delete(cache_key(ip))
        return
    end

    local ok, err = dict:set(cache_key(ip), cjson.encode(live), forever and 0 or ttl)
    if not ok then
        ngx.log(ngx.WARN, "temp_blacklist: shm set failed for ", ip, ": ", tostring(err))
    end
end

--- Merge new entries for ip into the cached list (dedupes identical entries).
function _M.merge_entries(ip, items)
    local dict = shm()
    if not dict or not ip or ip == "" then
        return
    end

    local rules, seen = {}, {}
    local existing = dict:get(cache_key(ip))
    if existing then
        local decoded = cjson.decode(existing)
        if type(decoded) == "table" then
            for _, item in ipairs(decoded) do
                if type(item) == "table" then
                    seen[entry_id(item)] = true
                    rules[#rules + 1] = item
                end
            end
        end
    end

    for _, item in ipairs(items) do
        if type(item) == "table" and not seen[entry_id(item)] then
            seen[entry_id(item)] = true
            rules[#rules + 1] = item
        end
    end

    _M.cache_rules(ip, rules)
end

function _M.on_entry_added(item)
    if type(item) ~= "table" then
        return
    end
    local ip = item.ip
    if not ip or ip == "" then
        return
    end
    _M.merge_entries(ip, { item })
end

function _M.lookup_site_id()
    return site_resolver.lookup_site_id()
end

--- uri: the URI to match; nil reads $request_uri, only when ip has entries.
function _M.check(ip, uri)
    if not ip or ip == "" then
        return false
    end

    local dict = shm()
    if not dict then
        return false
    end

    local cached = dict:get(cache_key(ip))
    if not cached or cached == "" then
        return false
    end

    local rules = rules_cache:get(cached)
    if not rules then
        rules = cjson.decode(cached)
        if type(rules) ~= "table" then
            return false
        end
        for _, item in ipairs(rules) do
            if type(item) == "table" then
                item._mk, item._mp = compile_url(item.url)
            end
        end
        rules_cache:set(cached, rules, RULES_CACHE_TTL)
    end
    if uri == nil then
        uri = ngx.var.request_uri or ngx.var.uri
    end
    return rules_match(rules, uri or "", site_resolver.lookup_site_id())
end

--- Load every temporaryblacklist:* entry from Redis into shm (one pass).
local function sync_from_redis()
    if site_resolver.redis_down() then
        return
    end

    local red, err = get_redis(5000)
    if not red then
        ngx.log(ngx.WARN, "temp_blacklist: sync redis connect failed: ", tostring(err))
        site_resolver.mark_redis_down(err)
        return
    end

    local by_ip, total = {}, 0
    local cursor = "0"
    repeat
        local res, scan_err = red:scan(cursor, "MATCH", "temporaryblacklist:*", "COUNT", SYNC_SCAN_COUNT)
        if not res then
            ngx.log(ngx.WARN, "temp_blacklist: sync scan failed: ", tostring(scan_err))
            red:close()
            return
        end
        cursor = res[1]
        local keys = res[2] or {}
        for i = 1, #keys, SYNC_MGET_BATCH do
            local batch = {}
            for j = i, math.min(i + SYNC_MGET_BATCH - 1, #keys) do
                batch[#batch + 1] = keys[j]
            end
            local vals, merr = red:mget(unpack(batch))
            if not vals then
                ngx.log(ngx.WARN, "temp_blacklist: sync mget failed: ", tostring(merr))
                red:close()
                return
            end
            for _, raw in ipairs(vals) do
                if raw and raw ~= ngx.null and raw ~= "" then
                    local item = cjson.decode(raw)
                    if type(item) == "table" and item.ip and item.ip ~= "" then
                        local list = by_ip[item.ip]
                        if not list then
                            list = {}
                            by_ip[item.ip] = list
                        end
                        list[#list + 1] = item
                        total = total + 1
                    end
                end
            end
        end
    until cursor == "0"

    red:set_keepalive(10000, 100)

    for ip, items in pairs(by_ip) do
        _M.merge_entries(ip, items)
    end
    ngx.log(ngx.INFO, "temp_blacklist: synced ", total, " entries from redis")
end

local function sync_loop(premature)
    if premature or ngx.worker.exiting() then
        return
    end
    local ok, err = pcall(sync_from_redis)
    if not ok then
        ngx.log(ngx.ERR, "temp_blacklist: sync failed: ", tostring(err))
    end
end

local function subscribe_loop()
    local exiting = ngx.worker.exiting
    local backoff = 1
    while not exiting() and leader.hold(SUB_LEADER, SUB_TTL) do
        local red, err = get_redis(2000)
        if not red then
            ngx.log(ngx.ERR, "temp_blacklist: subscriber redis connect failed: ", tostring(err))
            leader.sleep(backoff)
            backoff = math.min(backoff * 2, SUB_MAX_BACKOFF)
            goto continue
        end

        red:set_timeout(leader.SUB_READ_TIMEOUT)
        do
            local ok_sub, sub_err = red:subscribe(CHANNEL_ADDED)
            if not ok_sub then
                ngx.log(ngx.ERR, "temp_blacklist: subscribe failed: ", tostring(sub_err))
                pcall(red.close, red)
                leader.sleep(backoff)
                backoff = math.min(backoff * 2, SUB_MAX_BACKOFF)
                goto continue
            end
        end

        backoff = 1
        ngx.log(ngx.INFO, "temp_blacklist: subscribed to ", CHANNEL_ADDED)

        while not exiting() do
            local msg, read_err = red:read_reply()
            if not msg then
                if read_err ~= "timeout" then
                    ngx.log(ngx.ERR, "temp_blacklist: read_reply failed: ", tostring(read_err))
                    break
                end
            elseif type(msg) == "table" and msg[1] == "message" and msg[2] == CHANNEL_ADDED then
                local payload = msg[3]
                if type(payload) == "string" and payload ~= "" then
                    local item = cjson.decode(payload)
                    if item then
                        _M.on_entry_added(item)
                    end
                end
            end
            if not leader.hold(SUB_LEADER, SUB_TTL) then
                break
            end
        end

        -- A subscribed connection cannot go back to the pool: just close it.
        pcall(red.close, red)

        if not leader.sleep(backoff) then
            break
        end
        backoff = math.min(backoff * 2, SUB_MAX_BACKOFF)
        ::continue::
    end
end

function _M.start_subscriber(premature)
    if premature or ngx.worker.exiting() then
        subscribing = false
        leader.release(SUB_LEADER)
        return
    end
    subscribing = true
    local ok, err = pcall(subscribe_loop)
    subscribing = false
    if not ok then
        ngx.log(ngx.ERR, "temp_blacklist: subscriber crashed: ", tostring(err))
    end
    leader.release(SUB_LEADER)
end

--- Every worker ticks; the one holding the lease runs the subscriber.
local function subscriber_tick(premature)
    if premature or ngx.worker.exiting() then
        if not subscribing then
            leader.release(SUB_LEADER)
        end
        return
    end
    if not subscribing and leader.hold(SUB_LEADER, SUB_TTL) then
        subscribing = true
        local ok, err = ngx.timer.at(0, _M.start_subscriber)
        if not ok then
            subscribing = false
            leader.release(SUB_LEADER)
            ngx.log(ngx.ERR, "temp_blacklist: failed to start subscriber: ", tostring(err))
        end
    end
    local ok, err = ngx.timer.at(SUB_TICK, subscriber_tick)
    if not ok and not ngx.worker.exiting() then
        ngx.log(ngx.ERR, "temp_blacklist: failed to reschedule subscriber tick: ", tostring(err))
    end
end

function _M.start()
    local ok, err = ngx.timer.at(0, subscriber_tick)
    if not ok then
        ngx.log(ngx.ERR, "temp_blacklist: failed to start subscriber: ", tostring(err))
    end

    -- shm is shared, so one worker is enough for the bulk sync.
    if ngx.worker.id() == 0 then
        ok, err = ngx.timer.at(0, sync_loop)
        if ok then
            ok, err = ngx.timer.every(SYNC_INTERVAL, sync_loop)
        end
        if not ok then
            ngx.log(ngx.ERR, "temp_blacklist: failed to start sync timer: ", tostring(err))
        end
    end
end

return _M
