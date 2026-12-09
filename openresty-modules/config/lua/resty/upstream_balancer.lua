-- Dynamic origin upstream with per-worker keepalive pools.
--
-- `proxy_pass $backend` with a full URL makes nginx build an implicit upstream
-- per request, so every request opened a fresh TCP (and TLS) connection to the
-- origin. Instead, acl_access sets $origin_pass to "<scheme>://athens_origin"
-- (http_upstream_origin.conf) and this balancer connects to the peer carried in
-- $backend ("<scheme>://<ip>[:port]", built by upstream_redis), keeping idle
-- connections in ngx_lua's balancer pool.
--
-- Pools are keyed by peer sockaddr AND $host (also the upstream SNI via
-- proxy_ssl_name $host), so connections are never shared across sites or SNI
-- names. Variables (not ngx.ctx) carry the choice because cache_manager
-- ngx.exec()s to named locations, which clears ngx.ctx; $backend survives that
-- and is shared with slice subrequests.
--
-- Hostname backends cannot be passed to set_current_peer (no DNS in the
-- balancer phase); pass_target() returns the original URL for them so they keep
-- the old resolver path (no origin keepalive).

local balancer = require "ngx.balancer"

local ngx         = ngx
local var         = ngx.var
local log         = ngx.log
local ERR         = ngx.ERR
local tonumber    = tonumber
local str_match   = string.match
local str_find    = string.find

local _M = { _VERSION = "1.0.0" }

local UPSTREAM_NAME      = "athens_origin"
-- Idle pooled origin connections are dropped before the origin can close
-- them: common origin idle timeouts are 5 s (Node.js, Apache). A request
-- sent on a connection the origin already closed fails, and nginx does not
-- retry POST / PATCH on another one (no non_idempotent in
-- proxy_next_upstream), so a longer idle time meant sporadic 502s on forms.
local KEEPALIVE_IDLE_SEC = 4
local KEEPALIVE_MAX_REQS = 1000

local PASS = {
    http  = "http://" .. UPSTREAM_NAME,
    https = "https://" .. UPSTREAM_NAME,
}
local DEFAULT_PORT = { http = 80, https = 443 }

-- Parsed backends, keyed by the $backend string. Bounded: origin pools are
-- small, but reset wholesale if config churn ever grows it.
local CACHE_MAX = 4096
local cache, cache_n = {}, 0

local function valid_ipv4(h)
    local a, b, c, d = str_match(h, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return false end
    return tonumber(a) <= 255 and tonumber(b) <= 255
        and tonumber(c) <= 255 and tonumber(d) <= 255
end

-- "<scheme>://<host>[:port][/...]" -> { scheme, host, port } for IP literals,
-- false for anything the balancer cannot take (hostnames, bad ports).
local function parse(backend)
    local scheme, rest = str_match(backend, "^(https?)://(.+)$")
    if not scheme then return false end
    -- A URI part changes proxy_pass semantics; leave such values on the old path.
    if str_find(rest, "/", 1, true) then return false end

    local host, port
    if str_find(rest, "^%[") then
        local h, p = str_match(rest, "^(%[[%x:%.]+%])(.*)$")
        if not h then return false end
        host = h
        if p ~= "" then
            port = str_match(p, "^:(%d+)$")
            if not port then return false end
        end
    else
        local h, p = str_match(rest, "^([^:]+):?(%d*)$")
        if not h or not valid_ipv4(h) then return false end
        host = h
        if p ~= "" then port = p end
    end

    port = port and tonumber(port) or DEFAULT_PORT[scheme]
    if not port or port < 1 or port > 65535 then return false end
    return { scheme = scheme, host = host, port = port }
end

local function lookup(backend)
    local p = cache[backend]
    if p == nil then
        p = parse(backend)
        if cache_n >= CACHE_MAX then
            cache, cache_n = {}, 0
        end
        cache[backend] = p
        cache_n = cache_n + 1
    end
    return p
end

-- Access phase: value for $origin_pass. IP-literal backends go through the
-- keepalive upstream; anything else keeps the old direct-URL behaviour.
function _M.pass_target(backend)
    local p = lookup(backend)
    if p then
        return PASS[p.scheme]
    end
    return backend
end

-- balancer_by_lua: one peer per request (as before), retried only by nginx's
-- own stale-keepalive handling; set_more_tries is not used because the old
-- implicit single-address upstream had no failover either.
function _M.run()
    local backend = var.backend
    local p = backend and backend ~= "" and lookup(backend)
    if not p then
        log(ERR, "upstream_balancer: no usable origin in $backend: ", tostring(backend))
        return ngx.exit(ngx.ERROR)
    end

    -- Pool key = sockaddr + $host. For https this equals proxy_ssl_name $host,
    -- so the pooled connection's SNI always matches the request's.
    local ok, err = balancer.set_current_peer(p.host, p.port, var.host or "")
    if not ok then
        log(ERR, "upstream_balancer: set_current_peer ", backend, " failed: ", err)
        return ngx.exit(ngx.ERROR)
    end

    ok, err = balancer.enable_keepalive(KEEPALIVE_IDLE_SEC, KEEPALIVE_MAX_REQS)
    if not ok then
        log(ERR, "upstream_balancer: enable_keepalive failed: ", err)
    end
end

return _M
