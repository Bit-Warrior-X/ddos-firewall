-- Site-scoped listening ports from Redis key listening:{site_id}.
-- Value: { http_ports: [...], https_ports: [...] }
--
-- Edge-wide nginx listen sockets are NOT managed here. Angelos stores them under
-- Redis key "listeningports" and writes server_default_ports.conf (see
-- api_parser/core/listening_ports.py). This module only exposes each site's
-- selected HTTP/HTTPS ports for request logic.

local cjson = require "cjson.safe"
local site_resolver = require "resty.site_resolver"
local ngx = ngx

local _M = { _VERSION = "1.0.0" }

local SHM_NAME = "site_listening"
local REFRESH_SEC = 5

local l1 = {}
local EMPTY = { http_ports = {}, https_ports = {} }

local function get_redis(timeout)
    return site_resolver.get_redis(timeout or 2000)
end

local function normalize(payload)
    if type(payload) ~= "table" then
        return { http_ports = {}, https_ports = {} }
    end
    local http_ports = payload.http_ports
    local https_ports = payload.https_ports
    if type(http_ports) ~= "table" then
        http_ports = {}
    end
    if type(https_ports) ~= "table" then
        https_ports = {}
    end
    -- Legacy: flat list
    if #http_ports == 0 and #https_ports == 0 and payload[1] then
        for _, p in ipairs(payload) do
            if type(p) == "table" then
                local proto = tostring(p.protocol or "HTTP"):upper()
                if proto == "HTTPS" or proto == "SSL" or proto == "TLS" then
                    https_ports[#https_ports + 1] = p
                else
                    http_ports[#http_ports + 1] = p
                end
            end
        end
    end
    return { http_ports = http_ports, https_ports = https_ports }
end

local function load_from_redis(site_id)
    local red, err = get_redis()
    if not red then
        return nil, err
    end
    local key = "listening:" .. tostring(site_id)
    local raw, gerr = red:get(key)
    if gerr then
        -- Not "unset": keep the last-known-good settings on read errors.
        red:close()
        return nil, gerr
    end
    red:set_keepalive(10000, 100)
    if not raw or raw == ngx.null or raw == "" then
        return normalize(nil), nil, nil
    end
    return normalize(cjson.decode(raw)), nil, raw
end

local function publish(dict, sid, value, raw)
    local version = dict:incr("gen", 1, 0) or ngx.now()
    dict:set("ports:" .. sid, cjson.encode(value), 0)
    dict:set("updated:" .. sid, version, 0)
    dict:set("raw:" .. sid, ngx.md5(raw or ""), 0)
    l1[sid] = { ports = value, version = version }
end

local MGET_BATCH = 200

-- Runs in one worker (resty.leader); a site's version moves only when its raw
-- Redis value changed.
local function refresh_shm()
    local dict = ngx.shared[SHM_NAME]
    if not dict then
        return
    end
    local sids = {}
    for site_id, _ in pairs(site_resolver.list_site_domains()) do
        sids[#sids + 1] = tostring(site_id)
    end
    if site_resolver.redis_down() then
        return
    end
    local red, err = get_redis()
    if not red then
        site_resolver.mark_redis_down(err)
        return
    end
    for i = 1, #sids, MGET_BATCH do
        local keys = {}
        for j = i, math.min(i + MGET_BATCH - 1, #sids) do
            keys[#keys + 1] = "listening:" .. sids[j]
        end
        local vals, merr = red:mget(unpack(keys))
        if not vals or merr then
            -- Not "unset": keep the last-known-good settings on read errors.
            red:close()
            site_resolver.mark_redis_down(merr)
            return
        end
        for k = 1, #keys do
            local sid = sids[i + k - 1]
            local raw = vals[k]
            if raw == ngx.null then
                raw = nil
            end
            if dict:get("raw:" .. sid) ~= ngx.md5(raw or "") or not dict:get("updated:" .. sid) then
                publish(dict, sid, normalize(raw and raw ~= "" and cjson.decode(raw) or nil), raw)
            end
        end
    end
    red:set_keepalive(10000, 100)
    dict:set("updated", ngx.time(), 0)
end

function _M.get(site_id)
    site_id = site_id or site_resolver.lookup_site_id()
    if not site_id then
        return EMPTY
    end
    local sid = tostring(site_id)
    local dict = ngx.shared[SHM_NAME]
    local version = dict and (dict:get("updated:" .. sid) or 0) or 0
    local entry = l1[sid]
    if entry and entry.version == version and version > 0 then
        return entry.ports
    end
    if dict then
        local raw = dict:get("ports:" .. sid)
        if raw and raw ~= "" then
            local decoded = cjson.decode(raw)
            if type(decoded) == "table" then
                l1[sid] = { ports = decoded, version = version }
                return decoded
            end
        end
    end
    local loaded, _, raw = load_from_redis(site_id)
    if loaded then
        if dict then
            publish(dict, sid, loaded, raw)
        else
            l1[sid] = { ports = loaded, version = 0 }
        end
        return loaded
    end
    return EMPTY
end

_M.refresh = refresh_shm

--- Poll Redis from one worker (resty.leader); every worker reads the dict.
function _M.start_refresh()
    local ok, err = require("resty.leader").every("listening_manager", REFRESH_SEC, refresh_shm, 0.5)
    if not ok then
        ngx.log(ngx.ERR, "listening_manager: failed to start refresh: ", tostring(err))
    end
end

return _M
