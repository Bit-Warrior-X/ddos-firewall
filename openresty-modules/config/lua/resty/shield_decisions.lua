-- Queue Proxy Shield decisions / events to Angelos (/internal/shield_report).
local ngx = ngx
local cjson = require "cjson.safe"

local _M = { _VERSION = "1.0.0" }

local ANGELOS_HOST = "127.0.0.1"
local ANGELOS_PORT = tonumber(os.getenv("ANGELOS_PORT") or "") or 5000
local ANGELOS_URI = "/internal/shield_report"
local SHM_NAME = "shield_cfg"
local QUEUE_KEY = "report_q"
local QUEUE_MAX = 20000
local FLUSH_INTERVAL = 0.5
local BATCH_MAX = 40
local SOCK_TIMEOUT = 2000

local started = false

local function shm()
    return ngx.shared[SHM_NAME]
end

local function enqueue(kind, payload)
    local dict = shm()
    if not dict then
        return
    end
    local n = dict:llen(QUEUE_KEY) or 0
    if n >= QUEUE_MAX then
        dict:lpop(QUEUE_KEY)
    end
    local body = cjson.encode({ kind = kind, payload = payload })
    if body then
        dict:rpush(QUEUE_KEY, body)
    end
end

function _M.decision(site_id, decision, opts)
    opts = opts or {}
    site_id = tonumber(site_id) or 0
    local ip = opts.ip or ngx.var.remote_addr or ""
    -- The panel rejects decisions without site id, ip and decision (HTTP 400);
    -- refusals before a site is matched have no site to attach to.
    if site_id <= 0 or ip == "" or not decision or decision == "" then
        return
    end
    local payload = {
        site_id = site_id,
        ip = ip,
        username = opts.username,
        decision = decision,
        dry_run = opts.dry_run and true or false,
        path = opts.path or (ngx.var.request_uri or ngx.var.uri or ""),
        detail = opts.detail or "",
    }
    enqueue("decision", payload)
end

function _M.sharing(site_id, payload)
    payload = payload or {}
    payload.site_id = tonumber(site_id) or payload.site_id or 0
    enqueue("sharing", payload)
end

function _M.mac_scan(site_id, payload)
    payload = payload or {}
    payload.site_id = tonumber(site_id) or payload.site_id or 0
    enqueue("mac_scan", payload)
end

local function http_post(body)
    local sock = ngx.socket.tcp()
    sock:settimeout(SOCK_TIMEOUT)
    local ok, err = sock:connect(ANGELOS_HOST, ANGELOS_PORT)
    if not ok then
        return nil, "connect: " .. tostring(err)
    end
    local req = table.concat({
        "POST ", ANGELOS_URI, " HTTP/1.0\r\n",
        "Host: ", ANGELOS_HOST, "\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: ", #body, "\r\n",
        "Connection: close\r\n",
        "\r\n",
        body,
    })
    local _, serr = sock:send(req)
    if serr then
        sock:close()
        return nil, "send: " .. tostring(serr)
    end
    local chunks = {}
    while true do
        local data, rerr, partial = sock:receive(8192)
        if data then
            chunks[#chunks + 1] = data
        elseif partial and partial ~= "" then
            chunks[#chunks + 1] = partial
        end
        if rerr == "closed" then
            break
        end
        if rerr and rerr ~= "closed" then
            sock:close()
            return nil, "read: " .. tostring(rerr)
        end
        if not data and not partial then
            break
        end
    end
    sock:close()
    local raw = table.concat(chunks)
    local status = tonumber(raw:match("^HTTP/%d%.%d (%d+)")) or 0
    if status < 200 or status >= 300 then
        return nil, "http " .. tostring(status)
    end
    return true
end

local function flush(premature)
    if premature then
        return
    end
    local dict = shm()
    if not dict then
        return
    end
    for _ = 1, BATCH_MAX do
        local item = dict:lpop(QUEUE_KEY)
        if not item then
            break
        end
        local ok, err = http_post(item)
        if not ok then
            dict:lpush(QUEUE_KEY, item)
            ngx.log(ngx.WARN, "shield_decisions: flush failed: ", tostring(err))
            break
        end
    end
end

local function loop(premature)
    if premature then
        return
    end
    flush(false)
    local ok, err = ngx.timer.at(FLUSH_INTERVAL, loop)
    if not ok then
        ngx.log(ngx.ERR, "shield_decisions: reschedule failed: ", tostring(err))
    end
end

function _M.start()
    if started or ngx.worker.id() ~= 0 then
        return
    end
    started = true
    local ok, err = ngx.timer.at(0, loop)
    if not ok then
        ngx.log(ngx.ERR, "shield_decisions: start failed: ", tostring(err))
    end
end

return _M
