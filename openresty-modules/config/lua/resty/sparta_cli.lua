local cjson = require "cjson"

local _M = {}

-- sparta control socket (ebpf_firewall_unix.c): one request line per
-- connection, the reply is everything read until sparta closes it.
local SOCK_PATH = "/tmp/ebpf_fw.sock"
local BUF_SZ = 1024 -- sparta_cli's line buffer (BUF_SZ in ebpf_firewall_cli.c)
local CONNECT_TIMEOUT_MS = 1000
local SEND_TIMEOUT_MS = 2000
local READ_TIMEOUT_MS = 10000

local function result(output)
    if not output:find("ok") then
        return output, "sparta_cli returned error"
    end
    return output, nil
end

--- Run a shell command (forks). Returns output, nil on success or output, err otherwise.
function _M.capture(cmd)
    local handle, err = io.popen(cmd .. " 2>&1", "r")
    if not handle then
        return nil, "failed to run sparta_cli: " .. tostring(err)
    end

    local output = handle:read("*a") or ""
    handle:close()

    return result(output)
end

--- Same as capture("sparta_cli " .. table.concat(args, " ")) for commands that
--- sparta_cli only forwards to the daemon (e.g. TRAFFIC_*), but over a
--- non-blocking cosocket instead of fork+exec of a shell and the CLI.
--- Output (including sparta_cli's own error texts) and return values match.
function _M.command(...)
    local line = table.concat({ ... }, " ")
    if #line >= BUF_SZ - 2 then
        return result("command too long\n")
    end

    local sock = ngx.socket.tcp()
    sock:settimeouts(CONNECT_TIMEOUT_MS, SEND_TIMEOUT_MS, READ_TIMEOUT_MS)
    local ok = sock:connect("unix:" .. SOCK_PATH)
    if not ok then
        return result("failed\nFirewall is not running\n")
    end

    local sent, serr = sock:send(line .. "\n")
    if not sent then
        sock:close()
        return result("write: " .. tostring(serr) .. "\n")
    end

    local data, rerr, partial = sock:receive("*a")
    sock:close()
    if not data then
        return result((partial or "") .. "failed\n" .. tostring(rerr) .. "\n")
    end
    return result(data)
end

local function respond_failure(output, err)
    ngx.status = ngx.HTTP_INTERNAL_SERVER_ERROR
    ngx.header.content_type = "application/json"
    ngx.say(cjson.encode({ error = err, details = output }))
end

function _M.run(cmd)
    local output, err = _M.capture(cmd)
    if err then
        respond_failure(output, err)
        return nil
    end
    return output
end

--- run() for a daemon command over the socket (see command()).
function _M.run_command(...)
    local output, err = _M.command(...)
    if err then
        respond_failure(output, err)
        return nil
    end
    return output
end

return _M
