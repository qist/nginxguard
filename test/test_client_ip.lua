#!/usr/bin/env lua
--NginxGuard get_client_ip 代理头非公网 IP 过滤回归测试
--
--运行方式 (在 /opt/nginxguard 目录下):
--  lua test/test_client_ip.lua    (本地 Lua 即可, 内置 ngx/bit/cjson 最小桩)
--  resty test/test_client_ip.lua  (OpenResty 亦可)
--
--验收: CF-Connecting-IP / X-Real-IP / X-Forwarded-For 取出的 IP 若为
--私网、回环、链路本地、CGNAT、文档/保留/组播地址, 一律丢弃并回落 remote_addr,
--防止伪造内网 IP 命中 whiteip 直接穿透全部 WAF 检测。
--合法公网 IP 行为保持不变。

local PASS, FAIL = 0, 0
local function check(name, got, want)
    if got == want then
        PASS = PASS + 1
        print("  PASS  " .. name .. " -> " .. tostring(got))
    else
        FAIL = FAIL + 1
        print("  FAIL  " .. name .. " -> got " .. tostring(got) .. ", want " .. tostring(want))
    end
end

--最小运行桩 (lib.lua 顶层会捕获 ngx.re.find / ngx.var / cjson / bit)
local var_table = {}
ngx = {
    var = var_table,
    ctx = {},
    shared = {},
    re = { find = function() return nil end },
    time = os.time,
    today = os.date,
    log = function() end,
    header = {},
    status = 200,
    HTTP_FORBIDDEN = 403,
    say = function() end,
    exit = function() end,
}
package.preload["cjson"] = function()
    return { encode = function() return "{}" end, decode = function() return {} end }
end
package.preload["bit"] = function()
    return {
        tobit = function(x) return x end,
        band = function(a, b) return a & b end,
        bor = function(a, b) return a | b end,
        rshift = function(a, b) return a >> b end,
        lshift = function(a, b) return a << b end,
    }
end

local script_dir = (arg and arg[0] or ""):match("^(.*)[/\\]") or "."
package.path = script_dir .. "/../?.lua;" .. script_dir .. "/?.lua;" .. package.path
require "config"
require "lib"

local function run(remote, trust_proxy, cf, real, xff)
    var_table.remote_addr = remote
    var_table.http_cf_connecting_ip = cf
    var_table.http_x_real_ip = real
    var_table.http_x_forwarded_for = xff
    ngx.ctx = {
        _cfg = { trust_proxy_headers = trust_proxy },
        _is_cdn = true,
    }
    return get_client_ip()
end

local REMOTE = "8.8.4.4"

--合法公网 IP: 保持原有行为 (优先 CF -> X-Real-IP -> XFF 首项)
check("公网 CF-Connecting-IP 采用", run(REMOTE, "on", "8.8.8.8", nil, nil), "8.8.8.8")
check("公网 X-Real-IP 采用", run(REMOTE, "on", nil, "1.1.1.1", nil), "1.1.1.1")
check("公网 XFF 取首项", run(REMOTE, "on", nil, nil, "8.8.8.8, 10.0.0.1"), "8.8.8.8")
check("CF 非法格式回退 X-Real-IP", run(REMOTE, "on", "not-an-ip", "1.1.1.1", nil), "1.1.1.1")
check("无代理头用 remote_addr", run(REMOTE, "on", nil, nil, nil), REMOTE)
check("公网 IPv6 采用", run(REMOTE, "on", "2606:4700:4700::1111", nil, nil), "2606:4700:4700::1111")
check("公网边界 172.32.0.1 采用", run(REMOTE, "on", "172.32.0.1", nil, nil), "172.32.0.1")

--私网 / 回环 / 保留: 丢弃并回落 remote_addr
local rejected = {
    {"私网 10/8 (CF)", "10.8.28.200"},
    {"私网 172.16/12", "172.16.0.1"},
    {"私网 172.31/12", "172.31.255.254"},
    {"私网 192.168/16", "192.168.1.10"},
    {"回环 127.0.0.1", "127.0.0.1"},
    {"回环 127.1.2.3", "127.1.2.3"},
    {"链路本地 169.254.169.254", "169.254.169.254"},
    {"CGNAT 100.64.0.1", "100.64.0.1"},
    {"CGNAT 100.127.255.254", "100.127.255.254"},
    {"0.0.0.0/8", "0.0.0.0"},
    {"192.0.0.0/24", "192.0.0.1"},
    {"TEST-NET-1 192.0.2.1", "192.0.2.1"},
    {"TEST-NET-2 198.51.100.1", "198.51.100.1"},
    {"TEST-NET-3 203.0.113.1", "203.0.113.1"},
    {"benchmark 198.18.0.1", "198.18.0.1"},
    {"组播 224.0.0.1", "224.0.0.1"},
    {"保留 240.0.0.1", "240.0.0.1"},
    {"广播 255.255.255.255", "255.255.255.255"},
    {"IPv6 回环 ::1", "::1"},
    {"IPv6 未指定 ::", "::"},
    {"IPv6 ULA fc00::1", "fc00::1"},
    {"IPv6 ULA fd12:3456::1", "fd12:3456::1"},
    {"IPv6 链路本地 fe80::1", "fe80::1"},
    {"IPv6 组播 ff02::1", "ff02::1"},
    {"IPv6 文档 2001:db8::1", "2001:db8::1"},
    {"IPv4-mapped 私网 ::ffff:a08:1cc8", "::ffff:a08:1cc8"},
    {"IPv4-mapped 回环 ::ffff:7f00:1", "::ffff:7f00:1"},
}
for _, c in ipairs(rejected) do
    check("CF " .. c[1], run(REMOTE, "on", c[2], nil, nil), REMOTE)
end

--每个头通道都过滤
check("X-Real-IP 私网回落", run(REMOTE, "on", nil, "192.168.1.10", nil), REMOTE)
check("XFF 私网回落", run(REMOTE, "on", nil, nil, "10.8.28.200"), REMOTE)
check("XFF 回环回落", run(REMOTE, "on", nil, nil, "127.0.0.1"), REMOTE)
check("XFF 首项私网不跳取后项公网", run(REMOTE, "on", nil, nil, "10.8.28.200, 8.8.8.8"), REMOTE)
check("CF 私网时不继续信任 X-Real-IP", run(REMOTE, "on", "10.8.28.200", "1.1.1.1", nil), REMOTE)
check("CF 私网时不继续信任 XFF", run(REMOTE, "on", "127.0.0.1", nil, "8.8.8.8"), REMOTE)

--trust_proxy_headers=off: 任何代理头都不信任
check("trust_proxy off 忽略公网 CF", run(REMOTE, "off", "8.8.8.8", "1.1.1.1", "8.8.4.4"), REMOTE)

print("----")
print("pass=" .. PASS .. " fail=" .. FAIL)
os.exit(FAIL == 0 and 0 or 1)
