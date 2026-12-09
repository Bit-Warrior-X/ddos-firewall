-- luajit test.lua <path to config/lua>   (plain LuaJIT, no nginx needed)
package.path = (arg[1] or "../../config/lua") .. "/?.lua;" .. package.path
local isp = require "resty.shield_isp"

local cases = {
    -- consumer ISPs the substring match refused
    { "Telstra Victoria", false, nil },
    { "Mobile Network Operator", false, nil },
    { "Rogers Toronto", false, nil },
    { "Motorola Solutions", false, nil },
    { "Colombia Movil", false, nil },
    { "Comcast Colorado", false, nil },
    { "Google Fiber Inc.", false, nil },
    { "Storm Internet", false, nil },
    { "Comcast Cable Communications, LLC", false, nil },
    { "Deutsche Telekom AG", false, nil },
    { "", false, nil },
    { "-", false, nil },
    -- real hits
    { "Tor Exit Node", true, nil },
    { "TOR-EXIT", true, nil },
    { "NordVPN", false, "vpn" },
    { "Private VPN s.r.o.", false, "vpn" },
    { "Proxy Networks", false, "vpn" },
    { "Amazon.com, Inc.", false, "datacenter" },
    { "Amazon Technologies Inc.", false, "datacenter" },
    { "Google LLC", false, "datacenter" },
    { "Google Cloud", false, "datacenter" },
    { "DigitalOcean, LLC", false, "datacenter" },
    { "OVH SAS", false, "datacenter" },
    { "Hetzner Online GmbH", false, "datacenter" },
    { "Microsoft Corporation", false, "datacenter" },
    { "Cloudflare, Inc.", false, "datacenter" },
    { "ColoCrossing", false, "datacenter" },
    { "Some Data Center Ltd", false, "datacenter" },
    { "Euro-Datacenter", false, "datacenter" },
    { "CheapWebhosting LLC", false, "datacenter" },
    { "Bluehost Webhosting", false, "datacenter" },
    { "Choopa, LLC", false, "datacenter" },
}

local fails = 0
for _, c in ipairs(cases) do
    local tor, cls = isp.classify(c[1])
    if tor ~= c[2] or cls ~= c[3] then
        fails = fails + 1
        print(("FAIL %q -> tor=%s class=%s, want tor=%s class=%s"):format(
            c[1], tostring(tor), tostring(cls), tostring(c[2]), tostring(c[3])))
    end
end
local consumer = {
    { "LTD Broadband LLC", true }, { "The Cable of St. Kitts", true },
    { "CITYLINKFIBER", true }, { "Amazon.com, Inc.", false }, { "", false },
    { "Telstra Mobile", true },
}
for _, c in ipairs(consumer) do
    if isp.is_consumer(c[1]) ~= c[2] then
        fails = fails + 1
        print(("FAIL is_consumer(%q) ~= %s"):format(c[1], tostring(c[2])))
    end
end
print(("checks=%d fails=%d"):format(#cases + #consumer, fails))
os.exit(fails == 0 and 0 or 1)
