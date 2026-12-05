-- Panel / Angelos request signing for Athens internal endpoints (:9000).
--
-- Same scheme as Angelos (api_parser/utils/auth.py), keyed with the agent token
-- Angelos reads from TOKEN_FILE:
--   X-Dorian-Timestamp: <unix seconds>
--   X-Dorian-Signature: v1=<hex hmac_sha256(token, METHOD\npath\nts\nsha256_hex(body))>
-- `path` is the URI path; the path with its query string is also accepted.
--
-- check() returns true when the request may proceed; otherwise it has already
-- sent 401 {"error": missing_signature|stale_timestamp|bad_signature|replayed}
-- (or 403 for a wrong legacy token) and returns false.
--
-- Legacy: a matching token as "Authorization: Bearer <token>" or ?token= is
-- still accepted (the panel sends tokens until the edge advertises hmac-v1).
-- A signed request whose signature fails but which carries the right token is
-- accepted too, matching Angelos.
--
-- Rollout switch: `set $edge_auth_mode log;` in the location turns failures into
-- an error-log line instead of a rejection (default: enforce).

local sha256 = require "resty.sha256"
local rstr = require "resty.string"
local bit = require "bit"
local cjson = require "cjson.safe"

local bxor = bit.bxor
local byte, char, rep = string.byte, string.char, string.rep
local concat = table.concat

-- Same file as Angelos config.TOKEN_FILE.
local _M = { _VERSION = "1.0.0", token_file = "/usr/local/share/dorian/license/token" }

local TOKEN_TTL = 10          -- seconds between token file re-reads (per worker)
local MAX_SKEW = 300          -- signature window either side of the edge clock
local REPLAY_TTL = 600        -- a signature seen this recently is rejected
local REPLAY_DICT = "edge_auth"

local MESSAGES = {
    missing_signature = "Request signature required",
    stale_timestamp = "Request timestamp outside the allowed window",
    bad_signature = "Invalid request signature",
    replayed = "Request signature already used",
}

-- token cache -------------------------------------------------------------

local token_cache = { value = "", read_at = -math.huge }

local function read_token()
    local now = ngx.now()
    if now - token_cache.read_at < TOKEN_TTL then
        return token_cache.value
    end
    token_cache.read_at = now
    local f = io.open(_M.token_file, "r")
    if not f then
        ngx.log(ngx.ERR, "edge_auth: cannot read ", _M.token_file)
        token_cache.value = ""
        return ""
    end
    local raw = f:read("*a") or ""
    f:close()
    token_cache.value = raw:match("^%s*(.-)%s*$") or ""
    return token_cache.value
end

-- HMAC-SHA256 on top of resty.sha256 (no resty.hmac / resty.openssl here) -----

local function sha256_raw(s)
    local h = sha256:new()
    h:update(s)
    return h:final()
end

local pad_cache = { key = nil, ipad = nil, opad = nil }

local function pads(key)
    if pad_cache.key == key then
        return pad_cache.ipad, pad_cache.opad
    end
    local k = key
    if #k > 64 then
        k = sha256_raw(k)
    end
    k = k .. rep("\0", 64 - #k)
    local ip, op = {}, {}
    for i = 1, 64 do
        local b = byte(k, i)
        ip[i] = char(bxor(b, 0x36))
        op[i] = char(bxor(b, 0x5c))
    end
    pad_cache.key, pad_cache.ipad, pad_cache.opad = key, concat(ip), concat(op)
    return pad_cache.ipad, pad_cache.opad
end

local function hmac_sha256_hex(key, msg)
    local ipad, opad = pads(key)
    local inner = sha256:new()
    inner:update(ipad)
    inner:update(msg)
    local outer = sha256:new()
    outer:update(opad)
    outer:update(inner:final())
    return rstr.to_hex(outer:final())
end
_M.hmac_sha256_hex = hmac_sha256_hex

local function equal_ct(a, b)
    if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
        return false
    end
    local diff = 0
    for i = 1, #a do
        diff = bit.bor(diff, bxor(byte(a, i), byte(b, i)))
    end
    return diff == 0
end

-- request helpers -----------------------------------------------------------

local function header(headers, name)
    local v = headers[name]
    if type(v) == "table" then
        v = v[1]
    end
    if type(v) ~= "string" then
        return ""
    end
    return v:match("^%s*(.-)%s*$") or ""
end

local function request_body()
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    if data then
        return data
    end
    local file = ngx.req.get_body_file()
    if file then
        local f = io.open(file, "rb")
        if f then
            data = f:read("*a")
            f:close()
            return data or ""
        end
    end
    return ""
end

local function legacy_token(headers)
    local auth = header(headers, "authorization")
    local tok = auth:match("^[Bb][Ee][Aa][Rr][Ee][Rr]%s+(.+)$")
    if tok then
        return tok
    end
    local args = ngx.req.get_uri_args()
    local t = args.token
    if type(t) == "table" then
        t = t[1]
    end
    return type(t) == "string" and t or ""
end

--- Verify the v1 signature. Returns true, or false plus an error code.
function _M.verify(headers)
    local ts = header(headers, "x-dorian-timestamp")
    local sig = header(headers, "x-dorian-signature")
    if sig == "" or ts == "" then
        return false, "missing_signature"
    end
    local ts_n = ts:match("^%d+$") and tonumber(ts)
    if not ts_n or math.abs(ngx.time() - ts_n) > MAX_SKEW then
        return false, "stale_timestamp"
    end
    if sig:sub(1, 3) ~= "v1=" then
        return false, "bad_signature"
    end
    local key = read_token()
    if key == "" then
        return false, "bad_signature"
    end
    local given = sig:sub(4):match("^%s*(.-)%s*$"):lower()
    local body_hash = rstr.to_hex(sha256_raw(request_body()))
    local method = ngx.req.get_method():upper()
    local uri = ngx.var.uri
    local paths = { uri }
    local args = ngx.var.args
    if args and args ~= "" then
        paths[2] = uri .. "?" .. args
    end
    local request_uri = ngx.var.request_uri
    if request_uri and request_uri ~= paths[1] and request_uri ~= paths[2] then
        paths[#paths + 1] = request_uri
    end
    for _, path in ipairs(paths) do
        local expected = hmac_sha256_hex(key, method .. "\n" .. path .. "\n" .. ts .. "\n" .. body_hash)
        if equal_ct(expected, given) then
            local dict = ngx.shared[REPLAY_DICT]
            if dict then
                local ok, err = dict:add(expected, true, REPLAY_TTL)
                if not ok and err == "exists" then
                    return false, "replayed"
                end
            else
                ngx.log(ngx.WARN, "edge_auth: lua_shared_dict ", REPLAY_DICT,
                        " missing; replay protection off")
            end
            return true
        end
    end
    return false, "bad_signature"
end

local function reject(status, body)
    ngx.status = status
    ngx.header.content_type = "application/json"
    ngx.say(cjson.encode(body))
    return false
end

--- Gate the current request. Returns true to proceed; false after responding.
function _M.check()
    local headers = ngx.req.get_headers()
    local sig_present = header(headers, "x-dorian-signature") ~= ""
        or header(headers, "x-dorian-timestamp") ~= ""
    local code = "missing_signature"
    if sig_present then
        local ok, err = _M.verify(headers)
        if ok then
            return true
        end
        code = err
    end

    local tok = legacy_token(headers)
    if tok ~= "" then
        local key = read_token()
        if key ~= "" and equal_ct(tok, key) then
            return true
        end
    end

    local enforce = ngx.var.edge_auth_mode ~= "log"
    ngx.log(enforce and ngx.WARN or ngx.ERR, "edge_auth: ", ngx.var.request_method, " ",
            ngx.var.uri, " from ", ngx.var.remote_addr, ": ",
            (tok ~= "" and not sig_present) and "invalid token" or code,
            enforce and "" or " (not enforced)")
    if not enforce then
        return true
    end
    if tok ~= "" and not sig_present then
        return reject(403, { error = "invalid_token", message = "Invalid token" })
    end
    return reject(401, { error = code, message = MESSAGES[code] or "Unauthorized" })
end

return _M
