-- Shared per-request geo lookup (stored in ngx.ctx), backed by a per-worker
-- per-IP LRU so repeat clients skip the mmdb walk entirely.

local ngx = ngx
local ok_mm, maxminddb = pcall(require, "resty.maxminddb")
if not ok_mm then
    maxminddb = nil
end
local lrucache = require "resty.lrucache"

local CACHE_SIZE = 20000
local CACHE_TTL = 3600 -- mmdb only changes on reload (new workers anyway)
local cache = lrucache.new(CACHE_SIZE)

local _M = { _VERSION = "1.1.0" }

local function resolve(ip)
    local hit = cache:get(ip)
    if hit then
        return hit
    end

    local country, city, isp, asn
    local ready = maxminddb and maxminddb.initted and maxminddb.initted()
    if ready then
        country, city, isp, asn = maxminddb.lookup_fields(ip)
    end

    local geo = {
        country = (country and country ~= "") and country or "-",
        city = (city and city ~= "") and city or "-",
        isp = (isp and isp ~= "") and isp or "-",
        asn = asn or false,
    }
    -- Do not pin "no data" while the mmdb is not loaded.
    if ready then
        cache:set(ip, geo, CACHE_TTL)
    end
    return geo
end

function _M.get(ip)
    local geo = ngx.ctx._geo
    if not geo then
        ip = ip or ngx.var.remote_addr or ""
        if ip == "" then
            geo = { country = "-", city = "-", isp = "-", asn = false }
        else
            geo = resolve(ip)
        end
        ngx.ctx._geo = geo
    end
    return geo.country, geo.city, geo.isp
end

function _M.country(ip)
    return (_M.get(ip))
end

--- ASN number for ip (nil when unknown). Not tied to ngx.ctx, so it is safe
--- for any IP, and shares the LRU with get().
function _M.asn(ip)
    if not ip or ip == "" then
        return nil
    end
    return resolve(ip).asn or nil
end

return _M
