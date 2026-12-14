#!/bin/bash
# NemesIIS / CVE-2026-105519 编码归一化端到端测试
# 验证完整链路: 客户端原始请求 -> nginx $uri 归一化(解码一次) -> WAF 规则 -> 拦截判定
# 用法: HOST=grafana.qkagame.com IP=192.168.1.169 bash test/e2e_encoding_test.sh
# 依赖: curl; 测试目标须为已部署对应规则的节点 (禁止用 oauth2.998you.com)
HOST=${HOST:-grafana.qkagame.com}
IP=${IP:-192.168.1.169}
PORT=${PORT:-443}
pass=0; fail=0

r() { # 期望拒绝: 403(WAF) / 400(nginx 入口拒) / 000(连接层直接关闭, Go 对 %u 的处理) 均视为安全
  code=$(curl -sk -m 10 --resolve "$HOST:$PORT:$IP" -H "User-Agent: Mozilla/5.0" \
    -o /dev/null -w "%{http_code}" "https://$HOST:$PORT$1")
  if [ "$code" = "403" ] || [ "$code" = "400" ] || [ "$code" = "000" ]; then echo "PASS  $2 ($code)"; pass=$((pass+1))
  else echo "FAIL  $2 ($code, 期望403/400/000)"; fail=$((fail+1)); fi
}

t() { # $1=路径 $2=期望拦截(1/0) $3=标签
  code=$(curl -sk -m 10 --resolve "$HOST:$PORT:$IP" -H "User-Agent: Mozilla/5.0" \
    -o /dev/null -w "%{http_code}" "https://$HOST:$PORT$1")
  if [ "$2" = "1" ]; then
    if [ "$code" = "403" ]; then echo "PASS  $3 ($code)"; pass=$((pass+1))
    else echo "FAIL  $3 ($code, 期望403)"; fail=$((fail+1)); fi
  else
    if [ "$code" != "403" ]; then echo "PASS  $3 ($code)"; pass=$((pass+1))
    else echo "FAIL  $3 ($code, 期望非403)"; fail=$((fail+1)); fi
  fi
}

echo "== CVE-2026-105519 (cookieless token + ../? 穿越形态) =="
t "/(x(1))/winsxs/..%3f.aspx"     1 "单编码 %3f (解码出字面 ?)"
t "/(x(1))/winsxs/..%253f.aspx"   1 "双编码 %253f (解码一次剩字面 %3f)"
t "/(x(abc))/default.aspx"        0 "负例: 正常 aspx 页"

echo "== CVE-2026-142748 NemesIIS =="
t "/x/.../winsxs/t.aspx"          1 "多点段穿越 + aspx"
t "/(X(123))/...?/p.aspx"         1 "cookieless token /X/ + ..."
t "/page.aspx%22"                 1 "编码引号 (解码命中字面分支)"
t "/page.aspx%2522"               1 "双编码引号 (解码一次剩 %22 字面)"
r "/page.aspx%u0022"              "IIS %uXXXX 编码引号 (nginx 入口400或WAF403)"
t "/page.aspx%0a"                 1 "编码换行"
r "/page.aspx%u000a"              "IIS %uXXXX 编码换行 (nginx 入口400或WAF403)"
t "/x/...winsxs/t.html"          0 "负例: 非 aspx 且无 ../ 不拦"
t "/(x(1))/normal"                0 "负例: cookieless 无穿越不拦"
t "/login"                        0 "负例: 正常路径"

echo "----"
echo "pass=$pass fail=$fail"
[ $fail -eq 0 ]
