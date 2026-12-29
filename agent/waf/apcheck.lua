local http = require("socket.http")
local ltn12 = require("ltn12")
http.TIMEOUT = 0.05

local static = {
    css = true, js = true, png = true, jpg = true, jpeg = true, webp = true,
    gif = true, svg = true, woff = true, woff2 = true, ico = true,
}

local function static_request(method, uri)
    if (method ~= "GET" and method ~= "HEAD") or not uri:match("^/[%w_./%-]+$")
        or uri:find("//", 1, true) or uri:find("/../", 1, true) or uri:find("/./", 1, true) then
        return false
    end
    local ext = uri:lower():match("%.([a-z0-9]+)$")
    return ext and static[ext]
end

-- Cloudflare edge ranges. CF-Connecting-IP counts only when one of these is the connecting peer.
local cloudflare = {
    { "173.245.48.0", 20 }, { "103.21.244.0", 22 }, { "103.22.200.0", 22 }, { "103.31.4.0", 22 },
    { "141.101.64.0", 18 }, { "108.162.192.0", 18 }, { "190.93.240.0", 20 }, { "188.114.96.0", 20 },
    { "197.234.240.0", 22 }, { "198.41.128.0", 17 }, { "162.158.0.0", 15 }, { "104.16.0.0", 13 },
    { "104.24.0.0", 14 }, { "172.64.0.0", 13 }, { "131.0.72.0", 22 },
}

local function number(ip)
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    return a and ((a * 256 + b) * 256 + c) * 256 + d
end

-- Cloudflare edge IPv6 ranges as first-32-bit hex bounds (inclusive) of the expanded address.
local cloudflare6 = {
    { "2400cb00", "2400cb00" }, { "26064700", "26064700" }, { "2803f800", "2803f800" },
    { "2405b500", "2405b500" }, { "24058100", "24058100" }, { "2a0698c0", "2a0698c7" },
    { "2c0ff248", "2c0ff248" },
}

local function expand6(ip)
    if not ip:find(":") then return nil end
    ip = ip:lower():gsub("%%.*$", "")
    if ip:find("[^0-9a-f:]") then return nil end
    local words = {}
    local head, tail = ip:match("^(.-)::(.*)$")
    if head then
        local left, right = {}, {}
        for w in head:gmatch("[^:]+") do left[#left + 1] = w end
        for w in tail:gmatch("[^:]+") do right[#right + 1] = w end
        local missing = 8 - #left - #right
        if missing < 1 then return nil end
        for _, w in ipairs(left) do words[#words + 1] = w end
        for _ = 1, missing do words[#words + 1] = "0" end
        for _, w in ipairs(right) do words[#words + 1] = w end
    else
        for w in ip:gmatch("[^:]+") do words[#words + 1] = w end
    end
    if #words ~= 8 then return nil end
    local out = {}
    for i, w in ipairs(words) do
        if #w > 4 or not w:match("^%x*$") or #w == 0 then return nil end
        out[i] = string.format("%04x", tonumber(w, 16))
    end
    return table.concat(out)
end

local function from_cloudflare(ip)
    local peer = number(ip)
    if peer then
        for _, range in ipairs(cloudflare) do
            local size = 2 ^ (32 - range[2])
            if math.floor(peer / size) == math.floor(number(range[1]) / size) then return true end
        end
        return false
    end
    local expanded = expand6(ip or "")
    if not expanded then return false end
    local high = expanded:sub(1, 8)
    for _, range in ipairs(cloudflare6) do
        if high >= range[1] and high <= range[2] then return true end
    end
    return false
end

local function client_ip(r)
    local peer = r.useragent_ip or ""
    if from_cloudflare(peer) then
        local supplied = r.headers_in["CF-Connecting-IP"]
        if supplied and #supplied <= 45 and supplied:match("^[%x:.]+$") then return supplied end
    end
    return peer
end

local function pass_cookie(raw)
    for entry in (raw or ""):gmatch("[^;]+") do
        local value = entry:match("^%s*_ironline_pass=([A-Za-z0-9_.%-]+)%s*$")
        if value and #value <= 64 then return "_ironline_pass=" .. value end
    end
end

function ironline_check(r)
    local uri = r.unparsed_uri or ""
    local path = uri:match("^[^?]*")
    if path == "/_ironline/challenge" or path == "/_ironline/challenge/verify" or static_request(r.method, uri) then
        return apache2.DECLINED
    end
    local ok, _, status, headers = pcall(http.request, {
        url = "http://127.0.0.1:9099/check",
        redirect = false,
        sink = ltn12.sink.null(),
        headers = {
            ["X-Real-IP"] = client_ip(r),
            ["X-Original-URI"] = uri,
            ["X-Original-Method"] = r.method or "",
            ["X-Original-Host"] = r.headers_in["Host"] or r.hostname or "",
            ["User-Agent"] = r.headers_in["User-Agent"] or "",
            ["Cookie"] = pass_cookie(r.headers_in["Cookie"]),
        },
    })
    local event = ok and headers and headers["x-ironline-event"]
    if event and #event == 26 and event:match("^[A-Z2-7]+$") then
        r.subprocess_env["IRONLINE_WAF_EVENT"] = event
    end
    if ok and tonumber(status) == 403 then return 403 end
    if ok and tonumber(status) == 429 and headers and headers["x-ironline-challenge"] == "1" then
        r.headers_out["Cache-Control"] = "no-store"
        local ticket = headers["x-ironline-ticket"]
        if r.method == "GET" and ticket and #ticket == 32 and ticket:match("^[A-Za-z0-9_%-]+$") then
            r.err_headers_out["Location"] = "/_ironline/challenge?ticket=" .. ticket
            r.err_headers_out["Cache-Control"] = "no-store"
            return 303
        end
        r.err_headers_out["X-IronLine-Challenge"] = "1"
        r.err_headers_out["Cache-Control"] = "no-store"
        return 429
    end
    return apache2.DECLINED
end
