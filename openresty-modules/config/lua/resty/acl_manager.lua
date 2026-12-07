local redis      = require "resty.redis"
local cjson      = require "cjson.safe"
local mlcache    = require "resty.mlcache"
local handle_acl = require "resty.handle_acl"
local site_resolver = require "resty.site_resolver"
local ngx        = ngx

local log       = ngx.log
local ERR       = ngx.ERR
local WARN      = ngx.WARN
local INFO      = ngx.INFO
local DEBUG     = ngx.DEBUG
local timer_at  = ngx.timer.at
local worker    = ngx.worker
local shared    = ngx.shared
local null      = ngx.null
local unpack    = unpack or table.unpack

local _M = { _VERSION = "2.0.0" }

local REDIS_SOCK = "unix:/tmp/redis.sock"

-- One subscriber per nginx instance (resty.leader), not one per worker: every
-- handler below only touches shared state (Redis, the acl_cache shm, the
-- acl_init_state version and the site_resolver map/neg-cache epoch), and
-- apply_to_engine reads rules from shm, so the other workers need no copy.
local SUB_LEADER = "acl_subscriber"
local SUB_TTL = 15   -- > read timeout and max back-off: renewed after every read
local SUB_TICK = 5   -- how often a non-leader checks for a vacant leadership
-- Exact keyevent channels instead of PSUBSCRIBE __keyevent@0__:*: Redis then
-- only delivers the four events the handler used (no glob match per event,
-- no expire/incr/lpush/... traffic to filter in Lua).
local KEYEVENT_CHANNELS = {
    "__keyevent@0__:set",
    "__keyevent@0__:hset",
    "__keyevent@0__:del",
    "__keyevent@0__:expired",
}
local KEYEVENT_SET = {}
for _, ch in ipairs(KEYEVENT_CHANNELS) do
    KEYEVENT_SET[ch] = true
end
local VERSION_KEY = "acl_config_version"
local APPLIED_KEY = "acl_applied_version"
local APPLYING_PREFIX = "acl_applying:"

-- Names match Angelos waf:{site_id}:{name} keys.
local acl_rules = {
    { id = 1, name = "whitelist" },
    { id = 2, name = "blacklist" },
    { id = 3, name = "geo" },
    { id = 4, name = "antiheader" },
    { id = 5, name = "intervalfreqlimit" },
    { id = 6, name = "secondfreqlimit" },
    { id = 7, name = "responsefreq" },
    { id = 8, name = "useragent" },
    { id = 9, name = "anticc" },
}

local acl_rules_by_id = {}
local acl_rules_by_name = {}
for _, rule in ipairs(acl_rules) do
    acl_rules_by_id[rule.id] = rule
    acl_rules_by_name[rule.name] = rule
end

local cache
local cache_opts = {
    ttl      = 3600,
    neg_ttl  = 30,
    lru_size = 2000,
    ipc_shm  = "ipc_shared_dict",
}

-- Per-worker: last applied config version
local applied_version = 0

local function get_redis_connection(timeout)
    local red = redis:new()
    red:set_timeout(timeout or 2000)
    local ok, err = red:connect(REDIS_SOCK, { pool = "athens_redis_db0" })
    if not ok then
        log(ERR, "redis connect failed: ", tostring(err))
        return nil, err
    end
    -- Pools are per-DB, so only a fresh connection needs SELECT.
    if (red:get_reused_times() or 0) == 0 then
        local ok_sel, sel_err = red:select(0)
        if not ok_sel then
            red:close()
            log(ERR, "redis SELECT 0 failed: ", tostring(sel_err))
            return nil, sel_err or "select_0_failed"
        end
    end
    return red
end

local function pubsub_keepalive_ping(premature)
    if premature or worker.exiting() then
        return
    end

    local red, err = get_redis_connection(2000)
    if red then
        local ok, perr = red:ping()
        if not ok then
            log(WARN, "pubsub_keepalive_ping PING failed: ", tostring(perr))
        end
        pcall(function() red:set_keepalive(10000, 100) end)
    else
        log(WARN, "pubsub_keepalive_ping failed to connect Redis: ", tostring(err))
    end

    if not worker.exiting() then
        local ok, terr = timer_at(30, pubsub_keepalive_ping)
        if not ok then
            log(ERR, "pubsub_keepalive_ping: failed to schedule next timer: ", tostring(terr))
        end
    end
end

local function redis_key(site_id, rule_name)
    return "waf:" .. tostring(site_id) .. ":" .. rule_name
end

local function loader_rule(key)
    local red, err = get_redis_connection()
    if not red then
        return nil, "redis_conn_failed"
    end

    local val, gerr = red:get(key)
    red:set_keepalive(10000, 100)

    if not val or val == null then
        return nil, gerr or "not_found"
    end

    local parsed, perr = cjson.decode(val)
    if not parsed then
        return nil, "json_decode_failed"
    end

    return parsed
end

local function bump_version()
    local state = shared.acl_init_state
    if not state then
        return
    end
    local v = state:incr(VERSION_KEY, 1, 0)
    if not v then
        state:set(VERSION_KEY, 1, 0)
    end
    site_resolver.invalidate_domain_cache()
end

local function current_version()
    local state = shared.acl_init_state
    if not state then
        return 0
    end
    return tonumber(state:get(VERSION_KEY)) or 0
end

--- Host header may be bare ("xstream.wtf") on :80/:443, or host:port on
--- non-default ports. Panel Redis keys are often "host:port"; include both.
local function host_match_list(domains)
    local out = {}
    local seen = {}
    for _, d in ipairs(domains) do
        d = tostring(d or ""):lower()
        if d ~= "" and not seen[d] then
            seen[d] = true
            out[#out + 1] = d
        end
        local bare = d:match("^([^:]+)") or d
        if bare ~= "" and not seen[bare] then
            seen[bare] = true
            out[#out + 1] = bare
        end
    end
    return out
end

local function wrap_rule_with_hosts(rule_body, domains)
    local hosts = host_match_list(domains)
    if not hosts or #hosts == 0 then
        return nil
    end
    local host_list = table.concat(hosts, ",")
    local host_clause = '["Header","Host","is in","' .. host_list .. '"]'
    if not rule_body or rule_body == "" then
        return host_clause
    end
    return host_clause .. " \nAND \n" .. rule_body
end

--- Sites in a fixed order: numeric site id ascending (non-numeric ids after,
--- by string), each with its hosts sorted. pairs() order over the domain map
--- differs between workers and restarts, and each site's priority offset below
--- is its position here, so iterating the map directly gave the same rule a
--- different priority (and, where two sites' Host lists overlap, a different
--- winner) depending on which worker applied the version.
local function ordered_sites(site_domains)
    local sites = {}
    for site_id, domains in pairs(site_domains) do
        if type(domains) == "table" and #domains > 0 then
            local hosts = {}
            for i = 1, #domains do
                hosts[i] = tostring(domains[i])
            end
            table.sort(hosts)
            sites[#sites + 1] = { id = site_id, num = tonumber(site_id), hosts = hosts }
        end
    end
    table.sort(sites, function(a, b)
        if a.num and b.num then
            if a.num ~= b.num then
                return a.num < b.num
            end
        elseif a.num or b.num then
            return a.num ~= nil
        end
        return tostring(a.id) < tostring(b.id)
    end)
    return sites
end

--- Build merged { id, rules } for one ACL type across all sites (Host-scoped).
--- sites: ordered_sites() result, shared by all rule types of one apply so a
--- domain-map refresh during the (yielding) rebuild cannot mix site sets.
local function build_merged_cfg(rule_meta, sites)
    sites = sites or ordered_sites(site_resolver.list_site_domains())
    local merged = {}
    local priority_base = 0

    for _, site in ipairs(sites) do
        local key = redis_key(site.id, rule_meta.name)
        local cfg
        if cache then
            local err
            -- Read through to the shm: the subscriber that invalidated
            -- this key may run in another worker (its delete is not
            -- polled into this worker's L1).
            cache.lru:delete(key)
            cfg, err = cache:get(key, nil, loader_rule, key)
            if not cfg and err and err ~= "not_found" then
                log(WARN, "failed loading ", key, ": ", tostring(err))
            end
        else
            cfg = loader_rule(key)
        end

        if type(cfg) == "table" and type(cfg.rules) == "table" then
            for _, r in ipairs(cfg.rules) do
                if type(r) == "table" then
                    local wrapped = wrap_rule_with_hosts(r.rule, site.hosts)
                    if wrapped then
                        local prio = tonumber(r.priority) or 0
                        merged[#merged + 1] = {
                            action = tonumber(r.action) or 3,
                            priority = priority_base + prio,
                            rule = wrapped,
                        }
                    end
                end
            end
        end
        priority_base = priority_base + 100000
    end

    return {
        id = rule_meta.id,
        rules = merged,
    }
end

function _M.init()
    if cache then
        return true
    end

    local c, err = mlcache.new("acl_cache_instance", "acl_cache", cache_opts)
    if not c then
        log(ERR, "mlcache.new failed: ", tostring(err))
        return nil, err
    end

    cache = c
    log(INFO, "mlcache initialized for site-scoped ACLs")
    return true
end

--- Prefetch all waf:{site}:* keys into mlcache (no ngx_acl apply; needs request ctx).
function _M.load_all_rules()
    if not cache then
        local ok, err = _M.init()
        if not ok then
            return nil, err
        end
    end

    local site_domains = site_resolver.list_site_domains()
    local n = 0
    for site_id, _ in pairs(site_domains) do
        for _, rule in ipairs(acl_rules) do
            local key = redis_key(site_id, rule.name)
            cache:delete(key)
            local cfg, err = cache:get(key, nil, loader_rule, key)
            if cfg then
                n = n + 1
            elseif err and err ~= "not_found" then
                log(WARN, "failed loading ACL key '", key, "': ", tostring(err))
            end
        end
    end

    bump_version()
    log(INFO, "load_all_rules: prefetched ", n, " site ACL payload(s)")
    return true
end

--- Apply merged site ACLs into ngx_acl. Must run in request context.
--- ver: the config version being applied (read before the Redis yields, so a
--- bump during the rebuild is not lost).
function _M.apply_to_engine(ver)
    ver = ver or current_version()
    if not cache then
        local ok, err = _M.init()
        if not ok then
            return nil, err
        end
    end

    local all_ok = true
    local sites = ordered_sites(site_resolver.list_site_domains())
    for _, rule in ipairs(acl_rules) do
        local cfg = build_merged_cfg(rule, sites)
        local ok_set, res, set_err = pcall(handle_acl.set_acl_rule, cfg)
        if not ok_set or not res then
            all_ok = false
            log(ERR, "failed to apply ACL '", rule.name, "': ",
                tostring(ok_set and set_err or res))
        end
    end

    applied_version = ver
    return all_ok
end

local applying = false

--- Ensure ngx_acl matches latest Redis site configs (request context).
--- The rules live in shared memory, so one worker rebuilds per version; every
--- request used to start its own rebuild (yielding on Redis), interleaving
--- remove/add of the same rule ids across workers.
function _M.ensure_applied()
    local ver = current_version()
    if applied_version == ver and ver > 0 then
        return true
    end
    if applying then
        return true
    end

    local state = shared.acl_init_state
    if state and ver > 0 then
        if state:get(APPLIED_KEY) == ver then
            applied_version = ver
            return true
        end
        if not state:add(APPLYING_PREFIX .. ver, ngx.worker.pid(), 30) then
            return true
        end
    end

    applying = true
    local ok, res = pcall(_M.apply_to_engine, ver)
    applying = false
    if state and ver > 0 and ok and res then
        state:set(APPLIED_KEY, ver)
        state:delete(APPLYING_PREFIX .. ver)
    end
    -- On failure the lock is left to expire: retry after ~30s, not per request.
    if not ok then
        log(ERR, "ensure_applied: ", tostring(res))
        return nil, res
    end
    return res
end

local function parse_waf_payload(payload)
    -- waf:{site_id}:{rule_type} or waf_deleted:{site_id}:{rule_type}
    if type(payload) ~= "string" then
        return nil
    end

    local deleted, site_id, rule_type = payload:match("^waf_(deleted):(%d+):([%w_]+)$")
    if deleted then
        return "delete", tonumber(site_id), rule_type
    end

    site_id, rule_type = payload:match("^waf:(%d+):([%w_]+)$")
    if site_id then
        return "update", tonumber(site_id), rule_type
    end

    -- Legacy global key name
    if acl_rules_by_name[payload] then
        return "legacy", nil, payload
    end

    return nil
end

function _M.update_rule(rule_id, site_id)
    local rule = acl_rules_by_id[rule_id]
    if not rule then
        log(WARN, "update_rule: unknown rule_id: ", tostring(rule_id))
        return
    end

    if not cache then
        local ok, err = _M.init()
        if not ok then
            log(ERR, "update_rule: init failed: ", tostring(err))
            return
        end
    end

    if site_id then
        local key = redis_key(site_id, rule.name)
        cache:delete(key)
        cache:get(key, nil, loader_rule, key)
    else
        -- Invalidate all sites for this rule type
        local site_domains = site_resolver.list_site_domains()
        for sid, _ in pairs(site_domains) do
            cache:delete(redis_key(sid, rule.name))
        end
    end

    bump_version()
end

function _M.delete_rule(rule_id, site_id)
    local rule = acl_rules_by_id[rule_id]
    if not rule then
        log(WARN, "delete_rule: unknown rule_id: ", tostring(rule_id))
        return
    end

    if cache and site_id then
        cache:delete(redis_key(site_id, rule.name))
    elseif cache then
        local site_domains = site_resolver.list_site_domains()
        for sid, _ in pairs(site_domains) do
            cache:delete(redis_key(sid, rule.name))
        end
    end

    bump_version()
end

local function handle_payload(payload)
    log(DEBUG, "acl update payload=", payload)
    local action, site_id, rule_type = parse_waf_payload(payload)
    if action and rule_type then
        local rule = acl_rules_by_name[rule_type]
        if rule then
            if action == "delete" then
                _M.delete_rule(rule.id, site_id)
            else
                _M.update_rule(rule.id, site_id)
            end
        end
    elseif payload:match("^domain:") then
        bump_version()
    end
end

local leader = require "resty.leader"
local subscribing = false

--- Leader-only: SUBSCRIBE and handle updates until an error, worker exit or
--- loss of leadership. Returns true if it got as far as subscribing.
local function subscribe_once()
    local red, err = get_redis_connection(2000)
    if not red then
        log(ERR, "start_redis_subscriber: redis conn failed: ", tostring(err))
        return false
    end

    pcall(function() red:set_timeout(leader.SUB_READ_TIMEOUT) end)

    local ok_sub, perr1 = red:subscribe("acl:updates")
    if not ok_sub then
        log(ERR, "start_redis_subscriber: subscribe acl:updates failed: ", tostring(perr1))
        pcall(red.close, red)
        return false
    end

    local ok_ke, perr2 = red:subscribe(unpack(KEYEVENT_CHANNELS))
    if not ok_ke then
        log(WARN, "start_redis_subscriber: subscribe __keyevent@0__ channels failed: ", tostring(perr2))
    end

    log(INFO, "start_redis_subscriber: subscribed to acl:updates")

    -- Changes published while no worker was subscribed (leader hand-over,
    -- reconnect) were missed: reload every site's rules once.
    local ok_load, lerr = pcall(_M.load_all_rules)
    if not ok_load then
        log(ERR, "start_redis_subscriber: resync failed: ", tostring(lerr))
    end

    while not worker.exiting() do
        local msg, read_err = red:read_reply()
        if not msg then
            if read_err ~= "timeout" then
                log(ERR, "start_redis_subscriber: pubsub read_reply failed: ", tostring(read_err))
                break
            end
        elseif type(msg) == "table" and msg[1] == "message" then
            local channel, payload = msg[2], msg[3]
            if (channel == "acl:updates" or KEYEVENT_SET[channel])
                    and type(payload) == "string" then
                handle_payload(payload)
            end
        end
        if not leader.hold(SUB_LEADER, SUB_TTL) then
            break
        end
    end

    pcall(red.close, red)
    return true
end

local function subscriber_loop(premature)
    if premature or worker.exiting() then
        subscribing = false
        leader.release(SUB_LEADER)
        return
    end

    log(INFO, "Starting Redis subscriber for site-scoped ACL updates...")

    local backoff = 1
    while not worker.exiting() and leader.hold(SUB_LEADER, SUB_TTL) do
        local ok, subscribed = pcall(subscribe_once)
        if not ok then
            log(ERR, "start_redis_subscriber: ", tostring(subscribed))
        elseif subscribed then
            backoff = 1
        end
        -- Exit-aware: a plain ngx.sleep would hold a gracefully exiting worker.
        if not leader.sleep(backoff) then
            break
        end
        backoff = math.min(backoff * 2, 10)
    end

    subscribing = false
    leader.release(SUB_LEADER)
    log(INFO, "start_redis_subscriber: exiting")
end

--- Every worker ticks; only the leader runs the subscriber. A dead or retired
--- leader is replaced within SUB_TTL + SUB_TICK.
local function subscriber_tick(premature)
    if premature or worker.exiting() then
        if not subscribing then
            leader.release(SUB_LEADER)
        end
        return
    end
    if not subscribing and leader.hold(SUB_LEADER, SUB_TTL) then
        subscribing = true
        local ok, err = timer_at(0, subscriber_loop)
        if not ok then
            subscribing = false
            leader.release(SUB_LEADER)
            log(ERR, "start_redis_subscriber: failed to start subscriber: ", tostring(err))
        end
    end
    local ok, err = timer_at(SUB_TICK, subscriber_tick)
    if not ok then
        log(ERR, "start_redis_subscriber: failed to reschedule tick: ", tostring(err))
    end
end

--- Called once per worker from init_worker (via a timer).
function _M.start_redis_subscriber(premature)
    if premature then
        return
    end

    local ok_k, err_k = timer_at(0, pubsub_keepalive_ping)
    if not ok_k then
        log(ERR, "start_redis_subscriber: failed to start keepalive timer: ", tostring(err_k))
    end

    subscriber_tick(false)
end

_M.acl_rules = acl_rules
_M.acl_rules_by_name = acl_rules_by_name

return _M
