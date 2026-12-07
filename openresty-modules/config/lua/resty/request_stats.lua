local ngx = ngx
local site_resolver = require "resty.site_resolver"
local counter_buffer = require "resty.counter_buffer"
-- Optional (it was pcall(require)'d on every request): resolved once.
local ok_geo, geo_lookup = pcall(require, "resty.geo_lookup")
if not (ok_geo and type(geo_lookup) == "table" and geo_lookup.get) then
    geo_lookup = nil
end

local _M = { _VERSION = "1.4.0" }

-- Collector bucket length (seconds). stats_worker also publishes it in
-- stats_cache "STATS_INTERVAL" for modules that still read it from shm.
local STATS_INTERVAL = 60
_M.STATS_INTERVAL = STATS_INTERVAL

-- Additive counters are summed per worker and written to stats_cache by
-- resty.counter_buffer once a second (stats_worker.start starts the timer).
local counters = counter_buffer.new("stats_cache")

-- Per-interval "seen" / cardinality markers (one per client IP under attack)
-- live in their own dict so stats_cache stays small for the collector's and
-- the live API's get_keys(0) walks. Falls back to stats_cache if the dict is
-- not declared (old http_shared_dicts.conf).
local function seen_dict()
    return ngx.shared.stats_seen or ngx.shared.stats_cache
end

local UNKNOWN_SITE = "0"

local EXCLUDED_RESPONSE_STATUSES = {
    [444] = true, [499] = true, [408] = true,
    [500] = true, [501] = true, [502] = true, [503] = true, [504] = true,
    [904] = true, [929] = true, [978] = true,
}

local METHOD_COUNTERS = {
    GET = "get_count",
    POST = "post_count",
    DELETE = "delete_count",
    PUT = "put_count",
    HEAD = "head_count",
    PATCH = "patch_count",
    OPTIONS = "options_count",
}

-- $upstream_cache_status → counter; empty / "-" / unknown is cache_dynamic_count.
local CACHE_STATUS_COUNTERS = {
    HIT = "cache_hit_count",
    STALE = "cache_stale_count",
    UPDATING = "cache_updating_count",
    REVALIDATED = "cache_revalidated_count",
    MISS = "cache_miss_count",
    EXPIRED = "cache_expired_count",
    BYPASS = "cache_bypass_count",
}
local CACHE_CACHED_STATUS = {
    HIT = true,
    STALE = true,
    UPDATING = true,
    REVALIDATED = true,
}
local CACHE_MISS_STATUS = {
    MISS = true,
    EXPIRED = true,
}

-- Upper bounds (ms) of the 11 non-cumulative latency buckets; the last is +Inf.
local LATENCY_BOUNDS_MS = { 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000 }
_M.LATENCY_BUCKETS = #LATENCY_BOUNDS_MS + 1

local CONTENT_TYPE_EXACT = {
    ["text/html"] = "html",
    ["application/xhtml+xml"] = "html",
    ["text/css"] = "css",
    ["application/vnd.apple.mpegurl"] = "video",
    ["application/x-mpegurl"] = "video",
    ["application/dash+xml"] = "video",
    ["application/pdf"] = "document",
    ["application/xml"] = "document",
    ["text/xml"] = "document",
    ["text/plain"] = "document",
    ["application/octet-stream"] = "binary",
    ["application/zip"] = "binary",
    ["application/wasm"] = "binary",
}
local CONTENT_TYPE_PREFIX = {
    image = "image",
    video = "video",
    audio = "audio",
    font = "font",
}
_M.CONTENT_TYPE_FAMILIES = {
    "html", "css", "js", "json", "image", "video", "audio", "font", "document", "binary", "other",
}

function _M.content_type_family(content_type)
    if not content_type or content_type == "" then
        return "other"
    end
    local mime = content_type:match("^%s*([^;%s]+)")
    if not mime then
        return "other"
    end
    mime = mime:lower()

    local exact = CONTENT_TYPE_EXACT[mime]
    if exact then
        return exact
    end
    local major, minor = mime:match("^([^/]+)/(.+)$")
    if not major then
        return "other"
    end
    if minor == "javascript" or minor == "ecmascript" or minor == "x-javascript" then
        return "js"
    end
    if minor == "json" or minor:sub(-5) == "+json" then
        return "json"
    end
    if major == "application" and minor:sub(1, 5) == "font-" then
        return "font"
    end
    return CONTENT_TYPE_PREFIX[major] or "other"
end

local function latency_bucket(ms)
    for i, bound in ipairs(LATENCY_BOUNDS_MS) do
        if ms <= bound then
            return i
        end
    end
    return #LATENCY_BOUNDS_MS + 1
end

-- nginx upstream lists look like "502, 200" or "-, 0.004 : 0.010" (retries / redirects).
local function last_token(list)
    local last
    if list then
        for tok in list:gmatch("[^,:%s]+") do
            last = tok
        end
    end
    return last
end

local function sum_tokens(list)
    local total, seen = 0, false
    if list then
        for tok in list:gmatch("[^,:%s]+") do
            local v = tonumber(tok)
            if v then
                total = total + v
                seen = true
            end
        end
    end
    return total, seen
end

_M.last_token = last_token
_M.sum_tokens = sum_tokens

function _M.upstream_contacted()
    local addr = ngx.var.upstream_addr
    return addr ~= nil and addr ~= "" and addr ~= "-"
end

--- Final origin status, or nil when no response header came back from origin.
function _M.final_upstream_status()
    local header_time = last_token(ngx.var.upstream_header_time)
    if not header_time or header_time == "-" then
        return nil
    end
    return tonumber(last_token(ngx.var.upstream_status))
end

function _M.upstream_response_time_ms()
    local secs, seen = sum_tokens(ngx.var.upstream_response_time)
    if not seen then
        return nil
    end
    return secs * 1000
end

function _M.upstream_bytes_received()
    return (sum_tokens(ngx.var.upstream_bytes_received))
end

-- URI, User-Agent, Referer, Host and client IP are client-controlled: without a
-- cap one interval can create unlimited stats_cache keys, evicting real counters
-- and making the collectors' get_keys(0) scans stall the worker. Past the cap,
-- new values of a dimension are counted under OTHER_VALUE for that interval.
local MAX_DISTINCT_PER_INTERVAL = 2000
local OTHER_VALUE = "(other)"

-- Worker-local admission cache for bounded_incr, reset every bucket:
-- admitted[key] = this worker already knows base..value exists in stats_cache;
-- full[base]    = the bucket's distinct-value cap for base is reached.
local admitted, full, admitted_bucket = {}, {}, nil

local function current_bucket()
    return math.floor(ngx.now() / STATS_INTERVAL) * STATS_INTERVAL
end

-- Returns the value the count was recorded under (value or the overflow value).
-- A value is admitted (and its key created) synchronously the first time any
-- worker sees it in a bucket, so the "card:" count stays exact across workers;
-- after that this worker only buffers the increment.
local function bounded_incr(stats_cache, prefix, sid, value, n, bucket, other)
    if bucket ~= admitted_bucket then
        admitted, full, admitted_bucket = {}, {}, bucket
    end
    local base = prefix .. sid .. ":"
    local key = base .. value
    if admitted[key] then
        counters:incr(key, n)
        return value
    end
    if stats_cache:incr(key, n) then
        admitted[key] = true
        return value
    end
    if not full[base] then
        local card = seen_dict():incr("card:" .. base .. bucket, 1, 0, STATS_INTERVAL * 2)
        if not (card and card > MAX_DISTINCT_PER_INTERVAL) then
            stats_cache:incr(key, n, 0)
            admitted[key] = true
            return value
        end
        full[base] = true
    end
    value = other or OTHER_VALUE
    counters:incr(base .. value, n)
    return value
end

local function request_domain()
    local host = ngx.var.host
    if not host or host == "" then
        return "-"
    end
    if #host > 253 then
        return host:sub(1, 253)
    end
    return host
end

--- Site id string used in shm keys. Unmapped Hosts are "0".
function _M.current_site_id()
    if ngx.ctx._stats_site_id then
        return ngx.ctx._stats_site_id
    end

    -- Survives ngx.exec (ctx does not). Empty means access phase has not resolved yet.
    local var_id = ngx.var.site_id
    if var_id and var_id ~= "" then
        ngx.ctx._stats_site_id = var_id
        return var_id
    end

    -- Cosockets (Redis) are disabled in log_by_lua.
    local id
    if ngx.get_phase() == "log" then
        id = site_resolver.lookup_site_id_cached()
    else
        id = site_resolver.lookup_site_id()
    end
    local sid = id and tostring(id) or UNKNOWN_SITE
    ngx.ctx._stats_site_id = sid
    ngx.var.site_id = sid
    return sid
end

-- "s:<sid>:<name>" per (sid, name): saves building (hashing, interning) the
-- per-site key for each of the ~15 counters a request bumps. Bounded by
-- sites x counter names; rebuilt with the per-bucket admission cache.
local site_keys, site_keys_bucket = {}, nil

local function incr(_, sid, name, n)
    n = n or 1
    counters:incr(name, n)
    local keys = site_keys[sid]
    if not keys then
        keys = {}
        site_keys[sid] = keys
    end
    local key = keys[name]
    if not key then
        key = "s:" .. sid .. ":" .. name
        keys[name] = key
    end
    counters:incr(key, n)
end

local function log_origin(stats_cache, sid)
    incr(stats_cache, sid, "origin_request_count", 1)
    incr(stats_cache, sid, "traffic_origin_rx", _M.upstream_bytes_received())

    local status = _M.final_upstream_status()
    if not status then
        if tonumber(last_token(ngx.var.upstream_status)) == 504 then
            incr(stats_cache, sid, "origin_timeout_count", 1)
        else
            incr(stats_cache, sid, "origin_error_count", 1)
        end
    elseif status >= 200 and status < 300 then
        incr(stats_cache, sid, "origin_code2xx", 1)
    elseif status >= 300 and status < 400 then
        incr(stats_cache, sid, "origin_code3xx", 1)
    elseif status >= 400 and status < 500 then
        incr(stats_cache, sid, "origin_code4xx", 1)
    elseif status >= 500 and status < 600 then
        incr(stats_cache, sid, "origin_code5xx", 1)
    else
        incr(stats_cache, sid, "origin_error_count", 1)
    end

    local origin_ms = _M.upstream_response_time_ms() or 0
    incr(stats_cache, sid, "origin_lat_h" .. latency_bucket(origin_ms), 1)
    incr(stats_cache, sid, "origin_latency_sum_ms", origin_ms)
end

function _M.log_response()
    local stats_cache = ngx.shared.stats_cache
    local sid = _M.current_site_id()
    local domain = request_domain()

    local bucket = current_bucket()
    if bucket ~= site_keys_bucket then
        site_keys, site_keys_bucket = {}, bucket
    end

    local response_size = tonumber(ngx.var.bytes_sent) or 0
    incr(stats_cache, sid, "traffic_l7_tx", response_size)
    bounded_incr(stats_cache, "domain_tx:", sid, domain, response_size, bucket)

    local status = ngx.status
    if status >= 200 and status < 600 and not EXCLUDED_RESPONSE_STATUSES[status] then
        incr(stats_cache, sid, "response_count", 1)
    end

    incr(stats_cache, sid, "code" .. status, 1)

    local method_counter = METHOD_COUNTERS[ngx.var.request_method]
    if method_counter then
        incr(stats_cache, sid, method_counter, 1)
    else
        incr(stats_cache, sid, "others_count", 1)
    end

    local proto = ngx.var.server_protocol or ""
    if proto == "HTTP/1.0" then
        incr(stats_cache, sid, "http1_0_count", 1)
    elseif proto == "HTTP/1.1" then
        incr(stats_cache, sid, "http1_1_count", 1)
    elseif proto:sub(1, 6) == "HTTP/2" then
        incr(stats_cache, sid, "http2_count", 1)
    elseif proto:sub(1, 6) == "HTTP/3" then
        incr(stats_cache, sid, "http3_count", 1)
    else
        incr(stats_cache, sid, "http1_1_count", 1)
    end

    if _M.upstream_contacted() then
        log_origin(stats_cache, sid)
    end

    -- Blocked requests are excluded so the cache counters sum to request_count - blocked.
    if ngx.var.acl_blocked == "1" then
        return
    end

    local request_ms = (tonumber(ngx.var.request_time) or 0) * 1000
    incr(stats_cache, sid, "edge_lat_h" .. latency_bucket(request_ms), 1)
    incr(stats_cache, sid, "edge_latency_sum_ms", request_ms)

    -- Available in log phase after proxy_cache; empty on nocache locations.
    local cache_status = ngx.var.upstream_cache_status or ""
    incr(stats_cache, sid, CACHE_STATUS_COUNTERS[cache_status] or "cache_dynamic_count", 1)
    local cached = CACHE_CACHED_STATUS[cache_status] == true
    if cached then
        incr(stats_cache, sid, "traffic_cached_tx", response_size)
    end

    local family = _M.content_type_family(ngx.var.sent_http_content_type)
    local ct_suffix = sid .. ":" .. family
    counters:incr("ct_req:" .. ct_suffix, 1)
    counters:incr("ct_tx:" .. ct_suffix, response_size)
    if cached then
        counters:incr("ct_creq:" .. ct_suffix, 1)
        counters:incr("ct_ctx:" .. ct_suffix, response_size)
    end

    local uri = ngx.var.uri or "/"
    if uri == "" then
        uri = "/"
    end
    if #uri > 512 then
        uri = uri:sub(1, 512)
    end
    local url_value = bounded_incr(stats_cache, "cmu_req:", sid, domain .. " " .. uri, 1, bucket,
                                 OTHER_VALUE .. " " .. OTHER_VALUE)
    if CACHE_MISS_STATUS[cache_status] then
        counters:incr("cmu_miss:" .. sid .. ":" .. url_value, 1)
    end
end

-- The seen_ip / seen_site_ip markers this worker has already added in the
-- current bucket: a repeat add would fail anyway, so a returning client costs
-- no shm lock. seen_local[ip] = { [sid] = true }. Capped so an attack with
-- many distinct IPs falls back to the shm add instead of growing the worker.
local SEEN_LOCAL_MAX = 20000
local seen_local, seen_local_n, seen_local_bucket = {}, 0, nil
local seen_ip_prefix, seen_site_prefix

function _M.track_request()
    local stats_cache = ngx.shared.stats_cache
    local bucket = current_bucket()
    local sid = _M.current_site_id()
    local domain = request_domain()

    incr(stats_cache, sid, "request_count", 1)

    local request_size = tonumber(ngx.var.request_length) or 0
    incr(stats_cache, sid, "traffic_l7_rx", request_size)

    domain = bounded_incr(stats_cache, "domain_req_count:", sid, domain, 1, bucket)
    counters:incr("domain_rx:" .. sid .. ":" .. domain, request_size)

    -- Seen markers carry the bucket start so "unique in the interval" follows bucket edges.
    local ip = ngx.var.remote_addr
    if bucket ~= seen_local_bucket then
        seen_local, seen_local_n, seen_local_bucket = {}, 0, bucket
        seen_ip_prefix = "seen_ip:" .. bucket .. ":"
        seen_site_prefix = "seen_site_ip:" .. bucket .. ":"
    end
    local mine = seen_local[ip]
    if not mine then
        if seen_dict():add(seen_ip_prefix .. ip, true, STATS_INTERVAL * 2) then
            counters:incr("ip_count", 1)
        end
        if seen_local_n < SEEN_LOCAL_MAX then
            mine = {}
            seen_local[ip] = mine
            seen_local_n = seen_local_n + 1
        end
    end
    if not (mine and mine[sid]) then
        if seen_dict():add(seen_site_prefix .. sid .. ":" .. ip, true, STATS_INTERVAL * 2) then
            counters:incr("s:" .. sid .. ":ip_count", 1)
        end
        if mine then
            mine[sid] = true
        end
    end

    bounded_incr(stats_cache, "ip_req_count:", sid, ip, 1, bucket)

    local uri = ngx.var.uri or "/"
    if uri == "" then
        uri = "/"
    end
    if #uri > 512 then
        uri = uri:sub(1, 512)
    end
    bounded_incr(stats_cache, "url_req_count:", sid, uri, 1, bucket)

    local ua = ngx.var.http_user_agent or "-"
    if #ua > 256 then
        ua = ua:sub(1, 256)
    end
    bounded_incr(stats_cache, "ua_req_count:", sid, ua, 1, bucket)

    local country, isp = "-", "-"
    if geo_lookup then
        local c, _, i = geo_lookup.get(ip)
        country = c or "-"
        isp = i or "-"
    end
    counters:incr("country_req_count:" .. sid .. ":" .. country, 1)
    ngx.var.stats_country = country ~= "-" and country or ""

    if #isp > 256 then
        isp = isp:sub(1, 256)
    end
    counters:incr("isp_req_count:" .. sid .. ":" .. isp, 1)

    local referer = ngx.var.http_referer or "-"
    if #referer > 512 then
        referer = referer:sub(1, 512)
    end
    bounded_incr(stats_cache, "referer_req_count:", sid, referer, 1, bucket)
end

--- init_worker (every worker): start the per-worker counter flush timer.
function _M.start()
    counter_buffer.start()
end

--- Write this worker's buffered counters to stats_cache now.
function _M.flush()
    counter_buffer.flush_all()
end

return _M
