-- Queue Proxy Shield decisions / events to Angelos (/internal/shield_report).
local ngx = ngx
local cjson = require "cjson.safe"

local _M = { _VERSION = "1.0.0" }

local ANGELOS_HOST = "127.0.0.1"
local ANGELOS_PORT = tonumber(os.getenv("ANGELOS_PORT") or "") or 5000
local ANGELOS_URI = "/internal/shield_report"
-- Own dict so a full queue never competes with shield_cfg counters; falls
-- back to shield_cfg on configs that predate lua_shared_dict shield_queue.
local SHM_NAME = "shield_queue"
local SHM_FALLBACK = "shield_cfg"
local QUEUE_KEY = "report_q"
local QUEUE_MAX = 20000
local FLUSH_INTERVAL = 0.5
-- Events per POST (one JSON array) and POSTs per flush tick.
local BATCH_MAX = 200
local BATCHES_PER_FLUSH = 10
-- Per-event POSTs when Angelos predates array bodies (HTTP 400 on an array).
local LEGACY_BATCH_MAX = 40
local LEGACY_RETRY = 300
-- Identical decisions (site, ip, decision, dry_run) within this window are reported once.
local DEDUPE_TTL = 10
local SOCK_TIMEOUT = 2000

local started = false
local legacy_until = 0

local function shm()
    return ngx.shared[SHM_NAME] or ngx.shared[SHM_FALLBACK]
end

local function enqueue(kind, payload)
    local dict = shm()
    if not dict then
        return
    end
    -- Full queue: drop the new event before paying for the JSON encode.
    if (dict:llen(QUEUE_KEY) or 0) >= QUEUE_MAX then
        return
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
    local dry_run = opts.dry_run and true or false
    local dict = shm()
    if dict and not dict:add("dq:" .. site_id .. ":" .. ip .. ":" .. tostring(decision)
            .. (dry_run and ":d" or ":l"), true, DEDUPE_TTL) then
        return
    end
    local payload = {
        site_id = site_id,
        ip = ip,
        username = opts.username,
        decision = decision,
        dry_run = dry_run,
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
        return nil, "connect: " .. tostring(err), 0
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
        return nil, "send: " .. tostring(serr), 0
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
        if rerr then
            sock:close()
            return nil, "read: " .. tostring(rerr), 0
        end
        if not data and not partial then
            break
        end
    end
    sock:close()
    local raw = table.concat(chunks)
    local status = tonumber(raw:match("^HTTP/%d%.%d (%d+)")) or 0
    if status < 200 or status >= 300 then
        return nil, "http " .. tostring(status), status
    end
    return true, nil, status
end

--- Put popped items back at the head of the queue in their original order.
local function requeue(dict, items, from)
    for i = #items, from, -1 do
        dict:lpush(QUEUE_KEY, items[i])
    end
end

local function pop_batch(dict, max)
    local items = {}
    for i = 1, max do
        local item = dict:lpop(QUEUE_KEY)
        if not item then
            break
        end
        items[i] = item
    end
    return items
end

--- Old Angelos: one POST per event.
local function flush_legacy(dict)
    local items = pop_batch(dict, LEGACY_BATCH_MAX)
    for i = 1, #items do
        local ok, err, status = http_post(items[i])
        if not ok then
            if status >= 400 and status < 500 then
                -- Rejected event: retrying cannot help, drop it.
                ngx.log(ngx.WARN, "shield_decisions: dropped event: ", tostring(err))
            else
                requeue(dict, items, i)
                ngx.log(ngx.WARN, "shield_decisions: flush failed: ", tostring(err))
                return
            end
        end
    end
end

--- Move events queued in shield_cfg by an older build into shield_queue.
local function migrate_old_queue(dict)
    local old = ngx.shared[SHM_FALLBACK]
    if not old or old == dict then
        return
    end
    for _ = 1, 1000 do
        local item = old:lpop(QUEUE_KEY)
        if not item then
            return
        end
        if (dict:llen(QUEUE_KEY) or 0) >= QUEUE_MAX then
            return
        end
        dict:rpush(QUEUE_KEY, item)
    end
end

local function flush(premature)
    if premature then
        return
    end
    local dict = shm()
    if not dict then
        return
    end
    migrate_old_queue(dict)
    for _ = 1, BATCHES_PER_FLUSH do
        if ngx.now() < legacy_until then
            flush_legacy(dict)
            return
        end
        local items = pop_batch(dict, BATCH_MAX)
        if #items == 0 then
            return
        end
        local ok, err, status = http_post("[" .. table.concat(items, ",") .. "]")
        if not ok then
            requeue(dict, items, 1)
            if status == 400 then
                -- Angelos without JSON-array support: per-event mode for a while.
                legacy_until = ngx.now() + LEGACY_RETRY
                ngx.log(ngx.WARN, "shield_decisions: batch rejected (HTTP 400), ",
                    "falling back to per-event reports for ", LEGACY_RETRY, "s")
            else
                ngx.log(ngx.WARN, "shield_decisions: flush failed: ", tostring(err))
                return
            end
        elseif #items < BATCH_MAX then
            return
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
