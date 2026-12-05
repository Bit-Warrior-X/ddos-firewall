-- Xtream / MAG credential helpers for Proxy Shield.
-- Username sources (in order):
--   1) query username=
--   2) path /live|movie|series|timeshift/USER/PASS/...
--   3) HTTP Basic auth user
-- MAC: query mac= / MacAddress= (portal / stalker)
local ngx = ngx

local _M = { _VERSION = "1.0.0" }

local STREAM_PATH_RE = [[^/(live|movie|series|timeshift)/([^/]+)/([^/]+)/]]
local API_PATH_RE = [[(?:^|/)(player_api\.php|get\.php|panel_api\.php|portal\.php|server/load\.php)(?:$|\?)]]

--- Query args parsed once per request (username() and mac() both need them).
local function uri_args()
    local ctx = ngx.ctx
    local args = ctx._shield_args
    if args == nil then
        args = ngx.req.get_uri_args() or false
        ctx._shield_args = args
    end
    return args or nil
end

function _M.username()
    if ngx.ctx._shield_user ~= nil then
        return ngx.ctx._shield_user ~= "" and ngx.ctx._shield_user or nil
    end

    local args = uri_args()
    local u = args and (args.username or args.user)
    if type(u) == "table" then
        u = u[1]
    end
    if type(u) == "string" and u ~= "" then
        ngx.ctx._shield_user = u
        return u
    end

    local uri = ngx.var.uri or ""
    local m = ngx.re.match(uri, STREAM_PATH_RE, "jo")
    if m and m[2] and m[2] ~= "" then
        ngx.ctx._shield_user = m[2]
        return m[2]
    end

    local auth = ngx.var.remote_user
    if auth and auth ~= "" then
        ngx.ctx._shield_user = auth
        return auth
    end

    local header = ngx.var.http_authorization
    if header then
        local b64 = header:match("^[Bb]asic%s+(.+)$")
        if b64 then
            local decoded = ngx.decode_base64(b64)
            if decoded then
                local user = decoded:match("^([^:]+)")
                if user and user ~= "" then
                    ngx.ctx._shield_user = user
                    return user
                end
            end
        end
    end

    ngx.ctx._shield_user = ""
    return nil
end

function _M.mac()
    if ngx.ctx._shield_mac ~= nil then
        return ngx.ctx._shield_mac ~= "" and ngx.ctx._shield_mac or nil
    end
    local args = uri_args()
    local mac = args and (args.mac or args.MacAddress or args.macaddress)
    if type(mac) == "table" then
        mac = mac[1]
    end
    if type(mac) == "string" and mac ~= "" then
        mac = mac:gsub("%s+", ""):upper()
        ngx.ctx._shield_mac = mac
        return mac
    end
    ngx.ctx._shield_mac = ""
    return nil
end

function _M.is_api_path(uri)
    uri = uri or ngx.var.request_uri or ngx.var.uri or ""
    local m = ngx.re.find(uri, API_PATH_RE, "jo")
    return m ~= nil
end

function _M.is_stream_path(uri)
    uri = uri or ngx.var.uri or ""
    local m = ngx.re.find(uri, [[^/(live|movie|series|timeshift)/]], "jo")
    return m ~= nil
end

function _M.is_portal_path(uri)
    uri = uri or ngx.var.request_uri or ngx.var.uri or ""
    local m = ngx.re.find(uri, [[(?:^|/)(portal\.php|c/|stalker_portal|server/load\.php)]], "jo")
    return m ~= nil
end

return _M
