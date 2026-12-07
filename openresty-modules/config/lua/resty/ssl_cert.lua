-- Dynamic SSL certificates for SNI via ssl_certificate_by_lua.
-- Flow: SNI host -> domain:{host} -> site_id -> ssl:{site_id} (PEM cert + key)
--
-- Cert updates are pushed by Angelos (SET ssl:{site_id} + PUBLISH ssl:updates).
-- One worker (resty.leader lock) subscribes; it bumps a shared generation counter
-- so every worker drops its L1 lrucache entries and reloads from Redis on the
-- next full handshake.
--
-- Note: TLS session resumption can skip ssl_certificate_by_lua entirely and keep
-- serving the previous certificate. server_ssl.conf disables session tickets and
-- uses a short session timeout so rotated certs take effect without an Athens restart.

local ssl = require "ngx.ssl"
local redis = require "resty.redis"
local cjson = require "cjson.safe"
local lrucache = require "resty.lrucache"

local _M = { _VERSION = "1.1.0" }

local REDIS_SOCK = "unix:/tmp/redis.sock"
local SHM_NAME = "ssl_certs"
local GEN_KEY = "gen"
local CACHE_TTL = 60
local CACHE_SIZE = 200

-- L1 cache: host -> { cert, key, site_id, gen, expire }
local cache, cache_err = lrucache.new(CACHE_SIZE)
if not cache then
    ngx.log(ngx.ERR, "ssl_cert: failed to create lrucache: ", tostring(cache_err))
end

-- Unknown SNI names, kept apart so a random-SNI flood cannot evict real
-- certificates from `cache` (and does not cost a Redis GET per handshake).
local NEG_TTL = 30
local neg_cache = lrucache.new(2000)

local site_resolver = require "resty.site_resolver"

local function shm()
    return ngx.shared[SHM_NAME]
end

local function current_gen()
    local dict = shm()
    if not dict then
        return 0
    end
    return tonumber(dict:get(GEN_KEY)) or 0
end

local function bump_gen()
    local dict = shm()
    if not dict then
        return 0
    end
    local new_gen, err = dict:incr(GEN_KEY, 1, 0)
    if not new_gen then
        ngx.log(ngx.ERR, "ssl_cert: gen incr failed: ", tostring(err))
        return current_gen()
    end
    return new_gen
end

local function normalize_host(host)
    if not host or host == "" then
        return ""
    end
    host = tostring(host)
    host = host:match("^([^:]+)") or host
    return host:lower()
end

local function get_redis(timeout)
    local red = redis:new()
    red:set_timeout(timeout or 1000)
    local ok, err = red:connect(REDIS_SOCK)
    if not ok then
        return nil, err
    end
    return red
end

local function release_redis(red)
    if red then
        pcall(function() red:set_keepalive(10000, 100) end)
    end
end

local function load_ssl_for_host(host)
    host = normalize_host(host)
    if host == "" then
        return nil, "empty_sni"
    end

    local gen = current_gen()
    local hit = cache and cache:get(host)
    if hit and hit.gen == gen and hit.expire and hit.expire > ngx.now() then
        if hit.disabled then
            return nil, "ssl_disabled"
        end
        return hit
    end
    if neg_cache and neg_cache:get(host) == gen then
        return nil, "domain_not_found"
    end

    -- On Redis trouble keep serving the last known certificate (even if its
    -- TTL ran out) instead of failing the handshake.
    local function redis_failed(err)
        site_resolver.mark_redis_down(err)
        if hit and not hit.disabled then
            return hit
        end
        return nil, "redis_error:" .. tostring(err)
    end
    -- The published domain map answers domain:{host} without Redis, and is
    -- authoritative for unknown names once complete.
    local mapped_id, authoritative = site_resolver.site_for_name(host)
    if not mapped_id and authoritative then
        if neg_cache then
            neg_cache:set(host, gen, NEG_TTL)
        end
        return nil, "domain_not_found"
    end
    if site_resolver.redis_down() then
        return redis_failed("circuit open")
    end

    local red, err = get_redis(1000)
    if not red then
        return redis_failed(err)
    end

    local site_id, gerr = mapped_id, nil
    if not site_id then
        site_id, gerr = red:get("domain:" .. host)
    end
    if gerr then
        red:close()
        return redis_failed(gerr)
    end
    if not site_id or site_id == ngx.null or site_id == "" then
        release_redis(red)
        if neg_cache then
            neg_cache:set(host, gen, NEG_TTL)
        end
        return nil, "domain_not_found"
    end

    local raw, rerr = red:get("ssl:" .. tostring(site_id))
    if rerr then
        red:close()
        return redis_failed(rerr)
    end
    release_redis(red)

    if not raw or raw == ngx.null or raw == "" then
        -- Known site without ssl key: treat as HTTP-only (do not use default cert).
        if cache then
            cache:set(host, { disabled = true, gen = gen, expire = ngx.now() + CACHE_TTL }, CACHE_TTL)
        end
        return nil, "ssl_disabled"
    end

    local obj = cjson.decode(raw)
    if type(obj) ~= "table" then
        return nil, "ssl_json_invalid"
    end

    local ssl_type = tostring(obj.ssl_type or ""):lower()
    local pem_cert = obj.ssl_cert or ""
    local pem_key = obj.ssl_cert_key or ""
    if ssl_type == "none" or pem_cert == "" or pem_key == "" then
        if cache then
            cache:set(host, { disabled = true, gen = gen, expire = ngx.now() + CACHE_TTL }, CACHE_TTL)
        end
        return nil, "ssl_disabled"
    end

    local der_cert, cerr = ssl.parse_pem_cert(pem_cert)
    if not der_cert then
        return nil, "parse_cert:" .. tostring(cerr)
    end

    local der_key, kerr = ssl.parse_pem_priv_key(pem_key)
    if not der_key then
        return nil, "parse_key:" .. tostring(kerr)
    end

    local entry = {
        cert = der_cert,
        key = der_key,
        site_id = tonumber(site_id),
        gen = gen,
        expire = ngx.now() + CACHE_TTL,
    }
    if cache then
        cache:set(host, entry, CACHE_TTL)
    end
    return entry
end

function _M.clear_cache(host)
    if not cache then
        return
    end
    if host and host ~= "" then
        cache:delete(normalize_host(host))
        if neg_cache then
            neg_cache:delete(normalize_host(host))
        end
    else
        cache:flush_all()
        if neg_cache then
            neg_cache:flush_all()
        end
    end
end

--- Invalidate L1 on this worker and bump shared gen so other workers drop stale hits.
function _M.invalidate(reason)
    local gen = bump_gen()
    _M.clear_cache()
    if ngx.worker.id() == 0 then
        ngx.log(ngx.WARN, "ssl_cert: invalidated caches gen=", gen,
            " reason=", tostring(reason or "update"))
    end
end

--- Called from ssl_certificate_by_lua_block.
function _M.certificate()
    local host, serr = ssl.server_name()
    if not host or host == "" then
        -- No SNI: keep the default server certificate from nginx.conf.
        return
    end

    local entry, err = load_ssl_for_host(host)
    if entry then
        local ok, cerr = ssl.clear_certs()
        if not ok then
            ngx.log(ngx.ERR, "ssl_cert: clear_certs failed: ", tostring(cerr))
            return
        end

        ok, cerr = ssl.set_cert(entry.cert)
        if not ok then
            ngx.log(ngx.ERR, "ssl_cert: set_cert failed for ", host, ": ", tostring(cerr))
            return
        end

        ok, cerr = ssl.set_priv_key(entry.key)
        if not ok then
            ngx.log(ngx.ERR, "ssl_cert: set_priv_key failed for ", host, ": ", tostring(cerr))
        end
        return
    end

    if err == "domain_not_found" or err == "empty_sni" then
        -- Unknown host: keep the default server certificate. INFO: random-SNI
        -- floods would otherwise write one error-log line per handshake.
        ngx.log(ngx.INFO, "ssl_cert: no dynamic cert for sni=", host, " err=", tostring(err))
        return
    end
    if err and err:sub(1, 12) == "redis_error:" then
        -- Redis unavailable and nothing cached: default cert, never abort.
        ngx.log(ngx.WARN, "ssl_cert: ", err, " for sni=", host, "; using default certificate")
        return
    end

    -- Known site with ssl_type=none (or empty certs): refuse HTTPS.
    -- clear_certs without set_cert aborts the handshake (no default-cert fallback).
    local ok, cerr = ssl.clear_certs()
    if not ok then
        ngx.log(ngx.ERR, "ssl_cert: clear_certs failed (http-only): ", tostring(cerr))
    end
    ngx.log(ngx.WARN, "ssl_cert: HTTPS disabled for sni=", host, " err=", tostring(err))
end

local function handle_update_payload(payload)
    if type(payload) ~= "string" or payload == "" then
        _M.invalidate("empty")
        return
    end
    -- Angelos publishes "ssl:{site_id}" or "ssl_deleted:{site_id}".
    _M.invalidate(payload)
end

-- One worker holds the subscription (resty.leader lock, renewed every read
-- timeout); invalidation reaches the other workers through the shared gen.
local SUB_LEADER = "ssl_cert_sub"
local SUB_TTL = 15
local SUB_TICK = 5
local KEYSPACE_PREFIX = "__keyspace@0__:"
local subscribing = false

-- Narrowest notification source the server's notify-keyspace-events allows:
-- keyspace events for ssl:* only, else every SET/DEL keyevent in DB 0.
local function notification_patterns(red)
    local res = red:config("get", "notify-keyspace-events")
    local flags = type(res) == "table" and type(res[2]) == "string" and res[2] or ""
    if flags:find("K", 1, true)
            and (flags:find("A", 1, true) or (flags:find("g", 1, true) and flags:find("$", 1, true))) then
        return { KEYSPACE_PREFIX .. "ssl:*" }
    end
    return { "__keyevent@0__:set", "__keyevent@0__:del" }
end

local function changed_ssl_key(msg)
    -- keyspace: { "pmessage", pattern, "__keyspace@0__:ssl:7", "set" }
    -- keyevent: { "pmessage", pattern, "__keyevent@0__:set", "ssl:7" }
    local channel, payload = msg[3], msg[4]
    if type(channel) == "string" and channel:sub(1, #KEYSPACE_PREFIX) == KEYSPACE_PREFIX then
        return channel:sub(#KEYSPACE_PREFIX + 1)
    end
    if type(payload) == "string" and payload:sub(1, 4) == "ssl:" then
        return payload
    end
    return nil
end

local function subscribe_loop()
    local leader = require "resty.leader"
    local backoff = 1
    while not ngx.worker.exiting() and leader.hold(SUB_LEADER, SUB_TTL) do
        local red, err = get_redis(2000)
        if not red then
            ngx.log(ngx.ERR, "ssl_cert: subscriber redis failed: ", tostring(err))
            leader.sleep(backoff)
            backoff = math.min(backoff * 2, 10)
            goto continue
        end

        do
            red:set_timeout(leader.SUB_READ_TIMEOUT)
            local patterns = notification_patterns(red)
            local ok_sub, sub_err = red:subscribe("ssl:updates")
            if not ok_sub then
                ngx.log(ngx.ERR, "ssl_cert: subscribe failed: ", tostring(sub_err))
                pcall(red.close, red)
                leader.sleep(backoff)
                backoff = math.min(backoff * 2, 10)
                goto continue
            end

            -- Backup path when Angelos SET happens without PUBLISH (or publish is missed).
            local ok_psub, psub_err = red:psubscribe(unpack(patterns))
            if not ok_psub then
                ngx.log(ngx.WARN, "ssl_cert: psubscribe failed: ", tostring(psub_err))
            end

            backoff = 1
            -- Updates published while nobody was subscribed were missed.
            _M.invalidate("subscribed")
            ngx.log(ngx.INFO, "ssl_cert: subscribed to ssl:updates + ", table.concat(patterns, " "))

            while not ngx.worker.exiting() do
                local msg, read_err = red:read_reply()
                if not msg then
                    if read_err ~= "timeout" then
                        ngx.log(ngx.ERR, "ssl_cert: read_reply failed: ", tostring(read_err))
                        break
                    end
                elseif type(msg) == "table" then
                    if msg[1] == "message" and msg[2] == "ssl:updates" then
                        handle_update_payload(msg[3])
                    elseif msg[1] == "pmessage" then
                        local key = changed_ssl_key(msg)
                        if key then
                            handle_update_payload(key)
                        end
                    end
                end
                if not leader.hold(SUB_LEADER, SUB_TTL) then
                    break
                end
            end

            pcall(red.close, red)
        end

        if not leader.sleep(backoff) then
            break
        end
        backoff = math.min(backoff * 2, 10)
        ::continue::
    end
end

function _M.start_subscriber(premature)
    if premature or ngx.worker.exiting() then
        return
    end
    subscribing = true
    local ok, err = pcall(subscribe_loop)
    subscribing = false
    if not ok then
        ngx.log(ngx.ERR, "ssl_cert: subscriber crashed: ", tostring(err))
    end
    require("resty.leader").release(SUB_LEADER)
end

--- Every worker ticks; the one that wins the lock runs the subscriber.
function _M.start()
    local leader = require "resty.leader"
    local function tick(premature)
        if premature or ngx.worker.exiting() then
            if not subscribing then
                leader.release(SUB_LEADER)
            end
            return
        end
        if not subscribing and leader.hold(SUB_LEADER, SUB_TTL) then
            local ok, err = ngx.timer.at(0, _M.start_subscriber)
            if not ok then
                ngx.log(ngx.ERR, "ssl_cert: failed to start subscriber: ", tostring(err))
                leader.release(SUB_LEADER)
            else
                subscribing = true
            end
        end
        ngx.timer.at(SUB_TICK, tick)
    end
    local ok, err = ngx.timer.at(0, tick)
    if not ok then
        ngx.log(ngx.ERR, "ssl_cert: failed to start subscriber: ", tostring(err))
    end
end

return _M
