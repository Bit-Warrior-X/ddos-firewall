-- Per-worker batching of purely additive shared-dict counters.
--
-- Hot-path code calls buf:incr(key, n) which only touches a worker-local Lua
-- table; one aligned timer per worker (just after every wall-clock second)
-- applies the sums with dict:incr(key, sum, 0[, ttl]). This trades <= ~1s of
-- visibility lag for far fewer shm lock acquisitions per request.
--
-- Only use it for counters nobody reads synchronously to make a decision in the
-- same request. Values are identical to direct incr calls, just delayed.
--
-- Falls back to a direct incr when the flush timer is not running (not
-- started, timer creation failed, worker exiting), and flushes inline from the
-- request path if the timer has stalled for STALL_AFTER seconds.

local ngx = ngx
local pairs = pairs
local ipairs = ipairs
local pcall = pcall
local floor = math.floor
local now = ngx.now
local worker_exiting = ngx.worker.exiting

local _M = { _VERSION = "1.0.0" }

-- Flush just after each second edge: per-second keys (l7_attack) and the
-- per-minute collector (stats_worker, edge + 0.2s) then see complete data.
local FLUSH_OFFSET = 0.05
local STALL_AFTER = 3

local buffers = {}
local running = false

local Buffer = {}
Buffer.__index = Buffer

--- New buffer for ngx.shared[shm_name]. ttl (optional, seconds) is passed as
--- incr's init_ttl, i.e. applied only when the flush creates the key.
function _M.new(shm_name, ttl)
    local self = setmetatable({
        shm = shm_name,
        ttl = (ttl and ttl > 0) and ttl or nil,
        pending = {},
        count = 0,
        flushed_at = now(),
    }, Buffer)
    buffers[#buffers + 1] = self
    return self
end

local function apply(dict, key, n, ttl)
    if ttl then
        return dict:incr(key, n, 0, ttl)
    end
    return dict:incr(key, n, 0)
end

function Buffer:flush()
    self.flushed_at = now()
    if self.count == 0 then
        return
    end
    local pending = self.pending
    self.pending, self.count = {}, 0
    local dict = ngx.shared[self.shm]
    if not dict then
        return
    end
    local ttl = self.ttl
    local failed, last_err = 0, nil
    for key, n in pairs(pending) do
        local ok, err = apply(dict, key, n, ttl)
        if not ok then
            failed = failed + 1
            last_err = err
        end
    end
    if failed > 0 then
        ngx.log(ngx.WARN, "counter_buffer: ", failed, " incr(s) failed on shm ", self.shm,
            ": ", tostring(last_err))
    end
end

function Buffer:incr(key, n)
    if not running or worker_exiting() then
        local dict = ngx.shared[self.shm]
        if dict then
            apply(dict, key, n, self.ttl)
        end
        return
    end
    local pending = self.pending
    local cur = pending[key]
    if cur then
        pending[key] = cur + n
    else
        pending[key] = n
        self.count = self.count + 1
    end
    if now() - self.flushed_at >= STALL_AFTER then
        self:flush()
    end
end

local function flush_all()
    for _, buf in ipairs(buffers) do
        local ok, err = pcall(buf.flush, buf)
        if not ok then
            ngx.log(ngx.ERR, "counter_buffer: flush of ", buf.shm, " failed: ", tostring(err))
        end
    end
end

_M.flush_all = flush_all

local schedule

local function on_timer(premature)
    if premature then
        -- Worker is exiting: write everything out and stop buffering.
        running = false
        flush_all()
        return
    end
    flush_all()
    schedule()
end

schedule = function()
    local t = now()
    local ok, err = ngx.timer.at(floor(t) + 1 + FLUSH_OFFSET - t, on_timer)
    if not ok then
        running = false
        flush_all()
        ngx.log(ngx.ERR, "counter_buffer: failed to schedule flush, using direct incr: ", tostring(err))
    end
end

--- init_worker (every worker); idempotent.
function _M.start()
    if running then
        return
    end
    running = true
    for _, buf in ipairs(buffers) do
        buf.flushed_at = now()
    end
    schedule()
end

return _M
