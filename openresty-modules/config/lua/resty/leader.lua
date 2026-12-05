-- Single-worker election for Redis pollers / subscribers.
--
-- Leadership is a shared-dict key (lua_shared_dict worker_leader) holding the
-- owner's pid with a TTL. The owner renews it on every tick; when the owner dies
-- or a reload retires it, the key expires (or is released) and the next worker
-- to tick takes over. Without the dict, worker 0 is the leader.

local ngx = ngx

local _M = { _VERSION = "1.0.0" }

local DICT_NAME = "worker_leader"

local function key_of(name)
    return "leader:" .. name
end

--- Acquire or renew leadership of `name` for `ttl` seconds. Returns true if held.
function _M.hold(name, ttl)
    local dict = ngx.shared[DICT_NAME]
    if not dict then
        return ngx.worker.id() == 0
    end
    local key, me = key_of(name), ngx.worker.pid()
    local owner = dict:get(key)
    if owner == me then
        dict:set(key, me, ttl)
        return true
    end
    if owner == nil then
        return (dict:add(key, me, ttl)) == true
    end
    return false
end

--- Give up leadership of `name` if this worker holds it.
function _M.release(name)
    local dict = ngx.shared[DICT_NAME]
    if dict and dict:get(key_of(name)) == ngx.worker.pid() then
        dict:delete(key_of(name))
    end
end

--- Run fn() every `interval` seconds in exactly one worker. Every worker ticks;
--- only the leader calls fn. A dead leader is replaced within ttl + interval.
function _M.every(name, interval, fn, first_delay)
    local ttl = math.max(interval * 3, 15)
    local function tick(premature)
        if premature or ngx.worker.exiting() then
            _M.release(name)
            return
        end
        if _M.hold(name, ttl) then
            local ok, err = pcall(fn)
            if not ok then
                ngx.log(ngx.ERR, "leader: ", name, " failed: ", tostring(err))
            end
            -- Renew after a long pass so it does not lapse mid-run.
            _M.hold(name, ttl)
        end
        local ok, err = ngx.timer.at(interval, tick)
        if not ok then
            ngx.log(ngx.ERR, "leader: ", name, " reschedule failed: ", tostring(err))
        end
    end
    local ok, err = ngx.timer.at(first_delay or 0, tick)
    if not ok then
        ngx.log(ngx.ERR, "leader: ", name, " start failed: ", tostring(err))
    end
    return ok, err
end

return _M
