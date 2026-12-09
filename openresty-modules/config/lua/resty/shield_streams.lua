-- Concurrent stream limits for the Proxy Shield Xtream profile.
--
-- Counts streams, not requests. A stream is one stream id under
-- /live|movie|series|timeshift/USER/PASS/.../<id>.<ext>. Each IP and each
-- user of a site has a small set of streams in shm:
--   "<id>|<last seen>|<open requests>;..."
-- A stream is active while one of its requests is open (a live .ts or a
-- movie download) or it was seen in the last IDLE seconds (HLS players
-- re-request the .m3u8 playlist every few seconds). Workers refresh "last
-- seen" of their open requests every REFRESH seconds, so an entry whose
-- worker died stops counting after STALE_OPEN seconds.
--
-- A request for a stream already in the set always passes (reconnects,
-- range requests, playlist refreshes). A new stream is refused when the set
-- already holds the limit of active streams. Ending the last open request
-- of a stream keeps it for IDLE seconds only if it was a playlist; a
-- finished .ts / movie request frees its slot at once, so zapping works.
local ngx = ngx
local tonumber, tostring = tonumber, tostring
local concat = table.concat

local _M = { _VERSION = "1.0.0" }

local SHM = "shield_cfg"
local IDLE = 15
local STALE_OPEN = 60
local REFRESH = 10
local KEY_TTL = 3600
local LOCK_TTL = 1
local LOCK_TRIES = 20
local MAX_ENTRIES = 64

local STREAM_ID_RE = [[^/(?:live|movie|series|timeshift)/[^/]+/[^/]+/(?:.*/)?([^/]+?)(?:\.([A-Za-z0-9]+))?$]]

_M.IDLE = IDLE
_M.STALE_OPEN = STALE_OPEN

local function shm()
    return ngx.shared[SHM]
end

-- Open requests of this worker: [set key .. "\0" .. id] = count.
local open_here = {}
local timer_started = false

--- Stream id and whether this is a playlist, from the URI.
function _M.stream_id(uri)
    local m = ngx.re.match(uri or "", STREAM_ID_RE, "jo")
    if not m or not m[1] or m[1] == "" then
        return nil
    end
    local ext = m[2] and m[2]:lower() or ""
    return m[1], ext == "m3u8" or ext == "m3u"
end

local function parse(raw)
    local set = {}
    if not raw or raw == "" then
        return set
    end
    for id, last, open in raw:gmatch("([^|;]+)|([%d.]+)|(%d+)") do
        set[#set + 1] = { id = id, last = tonumber(last) or 0, open = tonumber(open) or 0 }
    end
    return set
end

local function encode(set)
    local parts = {}
    for i = 1, #set do
        local e = set[i]
        parts[i] = e.id .. "|" .. string.format("%.0f", e.last) .. "|" .. e.open
    end
    return concat(parts, ";")
end

local function active(e, now)
    if e.open > 0 then
        return now - e.last < STALE_OPEN
    end
    return now - e.last < IDLE
end
_M._active = active

--- Drop inactive entries; returns the kept list.
local function prune(set, now)
    local out = {}
    for i = 1, #set do
        if active(set[i], now) then
            out[#out + 1] = set[i]
        end
    end
    return out
end

local function lock(d, key)
    local lk = "lk:" .. key
    for _ = 1, LOCK_TRIES do
        if d:add(lk, true, LOCK_TTL) then
            return lk
        end
        ngx.sleep(0.001)
    end
    return nil
end

local function unlock(d, lk)
    if lk then
        d:delete(lk)
    end
end

--- Under the set's lock: fn(set) returns the result; the set is saved.
local function with_set(d, key, now, fn)
    local lk = lock(d, key)
    if not lk then
        return nil, "busy"
    end
    local set = prune(parse(d:get(key)), now)
    local ok, res = pcall(fn, set)
    if ok then
        if #set == 0 then
            d:delete(key)
        else
            d:set(key, encode(set), KEY_TTL)
        end
    end
    unlock(d, lk)
    if not ok then
        return nil, res
    end
    return res
end

local function find(set, id)
    for i = 1, #set do
        if set[i].id == id then
            return set[i], i
        end
    end
end

--- Admit stream id into the set at key; false when the limit is reached.
local function admit(d, key, id, limit, long, now)
    local res, err = with_set(d, key, now, function(set)
        local e = find(set, id)
        if not e then
            if #set >= limit or #set >= MAX_ENTRIES then
                return false
            end
            e = { id = id, last = now, open = 0 }
            set[#set + 1] = e
        end
        e.last = now
        if long then
            e.open = e.open + 1
        end
        return true
    end)
    if res == nil then
        -- Lock contention or a broken entry: let the viewer through.
        ngx.log(ngx.WARN, "shield_streams: admit ", key, " failed open: ", tostring(err))
        return true, false
    end
    return res, res and long
end
_M._admit = admit

local function release(d, key, id, playlist, now)
    with_set(d, key, now, function(set)
        local e, i = find(set, id)
        if not e then
            return
        end
        if e.open > 0 then
            e.open = e.open - 1
        end
        if e.open == 0 and not playlist then
            table.remove(set, i)
        else
            e.last = now
        end
    end)
end
_M._release = release

local function refresh(premature)
    if premature then
        return
    end
    local d = shm()
    if not d then
        return
    end
    local now = ngx.now()
    local by_key = {}
    for k in pairs(open_here) do
        local key, id = k:match("^(.-)%z(.*)$")
        if key then
            local ids = by_key[key]
            if not ids then
                ids = {}
                by_key[key] = ids
            end
            ids[id] = true
        end
    end
    for key, ids in pairs(by_key) do
        with_set(d, key, now, function(set)
            for i = 1, #set do
                if ids[set[i].id] then
                    set[i].last = now
                end
            end
        end)
    end
end
_M._refresh = refresh

function _M.start()
    if timer_started then
        return
    end
    local ok, err = ngx.timer.every(REFRESH, refresh)
    if ok then
        timer_started = true
    else
        ngx.log(ngx.ERR, "shield_streams: refresh timer: ", tostring(err))
    end
end

-- Streams opened by requests of this worker that have not logged yet, by
-- request identity. ngx.ctx, $request_id and `set` variables all reset on
-- an internal redirect (cache_manager uses ngx.exec), so the identity is
-- connection number + request number on it + start time, which do not.
local pending = {}

local function request_ident()
    local var = ngx.var
    return tostring(var.connection) .. ":" .. tostring(var.connection_requests)
        .. ":" .. tostring(ngx.req.start_time())
end

local function track(key, id)
    local k = key .. "\0" .. id
    open_here[k] = (open_here[k] or 0) + 1
end

local function untrack(key, id)
    local k = key .. "\0" .. id
    local n = (open_here[k] or 0) - 1
    open_here[k] = n > 0 and n or nil
end

--- Access phase. Returns refused, "ip" | "user".
function _M.check(site_id, ip, username, settings, uri)
    local d = shm()
    if not d then
        return false
    end
    local id, playlist = _M.stream_id(uri)
    if not id then
        return false
    end
    _M.start()
    local now = ngx.now()
    local per_ip = tonumber(settings.concurrentStreamsPerIp) or 3
    local per_user = tonumber(settings.concurrentStreamsPerUser) or 3
    local long = not playlist
    local held = {}

    if per_ip > 0 then
        local key = "ss:ip:" .. site_id .. ":" .. ip
        local ok, opened = admit(d, key, id, per_ip, long, now)
        if not ok then
            return true, "ip"
        end
        if opened then
            held[#held + 1] = key
        end
    end
    if username and per_user > 0 then
        local key = "ss:u:" .. site_id .. ":" .. username
        local ok, opened = admit(d, key, id, per_user, long, now)
        if not ok then
            -- Give back the IP slot taken above.
            for _, k in ipairs(held) do
                release(d, k, id, false, now)
            end
            return true, "user"
        end
        if opened then
            held[#held + 1] = key
        end
    end
    if #held > 0 then
        for _, k in ipairs(held) do
            track(k, id)
        end
        local packed = (playlist and "1" or "0") .. "\t" .. id .. "\t" .. concat(held, "\t")
        local ident = request_ident()
        local list = pending[ident]
        if not list then
            list = {}
            pending[ident] = list
        end
        list[#list + 1] = packed
    end
    return false
end

local function do_release(premature, packed)
    local d = shm()
    if not d then
        return
    end
    local parts = {}
    for p in packed:gmatch("[^\t]+") do
        parts[#parts + 1] = p
    end
    local playlist, id = parts[1] == "1", parts[2]
    if not id then
        return
    end
    local now = ngx.now()
    for i = 3, #parts do
        release(d, parts[i], id, playlist, now)
    end
end

--- Log phase: close this request's open stream entries. The shm update
-- takes a lock (which may wait), and the log phase cannot wait, so it runs
-- in a zero-delay timer.
function _M.log_release()
    if next(pending) == nil then
        return
    end
    local ident = request_ident()
    local list = pending[ident]
    if not list then
        return
    end
    local packed = table.remove(list)
    if #list == 0 then
        pending[ident] = nil
    end
    local _, id, rest = packed:match("^(%d)\t([^\t]+)\t(.*)$")
    if id then
        for key in rest:gmatch("[^\t]+") do
            untrack(key, id)
        end
    end
    local tok, err = ngx.timer.at(0, do_release, packed)
    if not tok then
        ngx.log(ngx.WARN, "shield_streams: release timer: ", tostring(err))
    end
end

return _M
