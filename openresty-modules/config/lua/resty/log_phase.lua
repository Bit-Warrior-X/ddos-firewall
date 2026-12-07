-- log_by_lua entry points. One module call per request instead of a
-- pcall(require) plus three require() lookups, and $status read once for
-- l7_attack and l7_guard.

local ngx = ngx
local pcall = pcall
local request_stats = require "resty.request_stats"
local l7_attack = require "resty.l7_attack"
local l7_guard = require "resty.l7_guard"

-- resty.shield is optional.
local stream_release
do
    local ok, shield = pcall(require, "resty.shield")
    if ok and type(shield) == "table" then
        stream_release = shield.log_stream_release
    end
end

-- resty.site_attack (per-site Attack mode counters) is optional too.
local site_attack_log
do
    local ok, site_attack = pcall(require, "resty.site_attack")
    if ok and type(site_attack) == "table" then
        site_attack_log = site_attack.log
    end
end

local _M = { _VERSION = "1.0.0" }

--- Locations (location_log_response.conf).
function _M.run()
    if stream_release then
        pcall(stream_release)
    end
    request_stats.log_response()
    local status = ngx.var.status
    if site_attack_log then
        pcall(site_attack_log, status)
    end
    l7_attack.record(status)
    l7_guard.log(status)
end

--- Server level: requests rejected before location matching (400/408).
function _M.run_server()
    local status = ngx.var.status
    l7_attack.record(status)
    l7_guard.log(status)
end

return _M
