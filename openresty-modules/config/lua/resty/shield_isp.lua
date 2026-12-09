-- Classify a network by its ISP / organisation name (from the GeoIP ISP db),
-- for Proxy Shield's Block VPN / Tor / datacenter flags.
--
-- Matching is by whole word, not substring. Substrings misfire on real
-- consumer ISPs: "tor" is in "Victoria", "Operator", "Toronto", "Motorola";
-- "colo" is in "Colombia", "Colorado". Those viewers were refused as Tor or
-- datacenter. Brand names that only appear glued to other text (NordVPN,
-- ExpressVPN) are matched by suffix.
--
-- The name is a hint only. Tor exits come mainly from the tor: list, and
-- VPN / datacenter ASNs from the vpn_asn: / dc_asn: lists (shield.lua).

local _M = {}

-- Any of these words → datacenter.
local DC_WORDS = {
    hosting = true, hoster = true, webhosting = true, google = true,
    cloud = true, datacenter = true, datacentre = true,
    colo = true, colocation = true, colocrossing = true,
    amazon = true, aws = true, digitalocean = true, ovh = true, ovhcloud = true,
    hetzner = true, microsoft = true, azure = true, linode = true, akamai = true,
    vultr = true, contabo = true, leaseweb = true, choopa = true,
    cloudflare = true, oracle = true, alibaba = true, tencent = true,
    scaleway = true, servers = true, server = true, vps = true,
}

-- These words mean a consumer service from a company that also runs
-- datacenters (Google Fiber) → not datacenter.
local CONSUMER_WORDS = {
    fiber = true, fibre = true, broadband = true, cable = true, mobile = true,
    wireless = true, residential = true, dsl = true,
}

local CONSUMER_SUFFIXES = { "fiber", "fibre", "broadband" }

local VPN_WORDS = { vpn = true, proxy = true, proxies = true }

local function words(name)
    local set, list = {}, {}
    for w in name:gmatch("[%w]+") do
        if not set[w] then
            set[w] = true
            list[#list + 1] = w
        end
    end
    return set, list
end

--- True when the name says consumer access (fiber, cable, broadband...).
--- Used to overrule a datacenter ASN list entry: those lists carry some
--- residential ISPs ("LTD Broadband", "The Cable of St. Kitts").
function _M.is_consumer(isp)
    if type(isp) ~= "string" or isp == "" then
        return false
    end
    local set = words(isp:lower())
    for w in pairs(set) do
        if CONSUMER_WORDS[w] then
            return true
        end
        -- Glued brand names: CITYLINKFIBER, ACMEBROADBAND.
        for _, suffix in ipairs(CONSUMER_SUFFIXES) do
            if #w > #suffix and w:sub(-#suffix) == suffix then
                return true
            end
        end
    end
    return false
end

--- Classify an ISP name: returns is_tor, class ("vpn" | "datacenter" | nil).
function _M.classify(isp)
    if type(isp) ~= "string" or isp == "" or isp == "-" then
        return false, nil
    end
    local set, list = words(isp:lower())
    if set.tor then
        return true, nil
    end
    for _, w in ipairs(list) do
        if VPN_WORDS[w] or (#w > 3 and w:sub(-3) == "vpn") then
            return false, "vpn"
        end
    end
    -- "data center" written as two words.
    if set.data and (set.center or set.centre) then
        return false, "datacenter"
    end
    local dc = false
    for _, w in ipairs(list) do
        if DC_WORDS[w] or (#w > 7 and w:sub(-7) == "hosting") then
            dc = true
            break
        end
    end
    if dc then
        for _, w in ipairs(list) do
            if CONSUMER_WORDS[w] then
                return false, nil
            end
        end
        return false, "datacenter"
    end
    return false, nil
end

return _M
