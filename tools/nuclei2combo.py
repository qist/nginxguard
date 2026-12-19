#!/usr/bin/env python3
"""nuclei2combo: nuclei CVE 模板 → NginxGuard combo 规则草稿转换器 (P1 原型, 确定性转换无 LLM)

核心逻辑 = 请求侧攻击指纹检测:
- 模板利用请求中含攻击指纹 (SQLi 函数/穿越/SSTI/JNDI/反序列化...) → 生成 combo 草稿 + 测试用例
- 利用请求与正常流量无差异 (信息泄露/逻辑漏洞) → SKIP + 理由 (即人工判定"不可拦截"的自动化)

置信度分级:
  HIGH   = 指纹命中 + 端点路径可锚定 (直接可用, 人工复核后入库)
  MEDIUM = 指纹命中但端点为通用路径 (仅指纹条件, 需人工评估误伤面)
  SKIP   = 无请求侧指纹 (利用请求与正常流量不可区分), 输出理由

LLM 定位 (P1 后续): 仅处理本工具 SKIP 但公告/PoC 显示可拦的场景 (非结构化输入),
以及利用链跨多请求的模板; 输出仍需人工审核 + 引擎归一化语义测试把关。

用法: python3 nuclei2combo.py <模板.yaml>... [--outdir DIR]
"""
import sys, re, json, pathlib, argparse

try:
    import yaml
except ImportError:
    sys.exit("需要 pyyaml: pip3 install pyyaml")

from urllib.parse import unquote_plus, unquote

# ---------------------------------------------------------------------------
# 攻击指纹库: (名称, 解码后正则)。位置 (query/path/body/header) 由 payload 所在
# 部分决定 cond 字段: query→args, path→uri, body→body, header→header(见 NOTES)。
# 变量免疫: 指纹锚定函数名/结构, 与 nuclei 变量取值无关。
# traversal 特殊: 同时覆盖解码与编码形态 (nginx $uri 不解码 %2f, Go r.URL.Path 解码)
FINGERPRINTS = [
    ("sqli-updatexml",      r"updatexml\s*(?:\(|%28)"),
    ("sqli-extractvalue",   r"extractvalue\s*(?:\(|%28)"),
    ("sqli-concat0x",       r"concat\s*(?:\(|%28)\s*0x[0-9a-fA-F]"),
    ("sqli-union",          r"union(?:\s|%20|\+)+(?:all(?:\s|%20|\+)+)?select"),
    ("sqli-sleep",          r"sleep\s*(?:\(|%28)\s*\d"),
    ("sqli-benchmark",      r"benchmark\s*(?:\(|%28)"),
    ("sqli-loadfile",       r"load_file\s*(?:\(|%28)"),
    ("sqli-schema",         r"information_schema\."),
    ("sqli-bool",           r"(?:'|%27)\s*(?:or|and)\s*'?1'?\s*=\s*'?1"),
    ("traversal",           r"(?:\.\./|\.\.\\|\.\.%2f|%2e%2e%2f|\.\.%5c|%2e%2e/)"),
    ("ssti",                r"\{\{\s*[^{}\s][^{}]*\}\}"),
    ("xss-event",           r"\bon(?:click|focus|mouseover|mouseout|submit|change|keyup|keydown|keypress|error|load|unload|abort|resize|scroll|select|blur|dblclick|animationstart|animationend|transitionend|pointerover|pointerenter|pointerdown|pointerup|focusin|focusout|toggle|input)\s*(?:=|%3d)"),
    ("cmdi-nl",             r"[\r\n]\s*(?:ls|cat|whoami|id|uname|ifconfig|netstat|wget|curl|nc|ncat|bash|sh|chmod|chown|kill|rm|sudo|su|sleep|ping|echo)\b"),
    ("xxe",                 r"<!DOCTYPE|<!ENTITY\s"),
    ("deser-java",          r"rO0AB[a-zA-Z0-9+/=]{8,}"),
    ("deser-php",           r"O:\d+:\"[^\"]+\":\d+:"),
    ("php-wrapper",         r"(?:php|data|expect|zip|phar)://"),
    ("jndi",                r"\$\{\s*jndi[:\s]"),
    ("el-injection",        r"\$\{(?:jndi|env|system|file|java)\b[^}]*\}"),
    ("lfi-passwd",          r"(?:/|%2f)(?:etc|proc)(?:/|%2f)(?:passwd|shadow|self(?:/|%2f)environ)"),
    ("psql-meta",           r"(?:^|[\r\n;])\s*\\!\s*[a-z]"),
    ("groovy-ast",          r"@(?:ASTTest|Grab)\b"),
    ("hql-injection",       r"(?:^|[\s,+]|%20|%2c)(?:BaseObject|StringProperty)(?:\s|%20|\+)+as(?:\s|%20|\+)+[a-z_]\w*"),
    ("parse-schema",        r"/_SCHEMA/"),
]
# el-injection 覆盖 jndi/env 等表达式注入; SSTI 与 EL 的 {{}}/$() 形态分开

NUCLEI_VAR = re.compile(r"\{\{\s*(?:BaseURL|Hostname|RootURL|HostPort|interactsh-url|[a-zA-Z_][\w-]*|rand_[a-z_]+\([^)]*\)|base64(?:_decode|_encode)?\([^)]*\)|url_encode\([^)]*\)|trim(?:_prefix|_suffix)?\([^)]*\)|regex\([^)]*\)|reverse\([^)]*\)|md5\([^)]*\)|upper\([^)]*\)|lower\([^)]*\)|date\([^)]*\)|to_lower\([^)]*\))\s*\}\}")

SKIP_HINT = {
    "exposure": "信息泄露类: 漏洞在响应内容, 利用请求通常与正常流量无差异",
    "wordpress": "WP 插件类需看 payload 位置: 有指纹可拦, 纯枚举类不可",
    "logic": "逻辑漏洞: 请求形态与正常业务相同",
    "bruteforce": "爆破类走 CC 防护, 不走 combo",
}

def strip_vars(s: str) -> str:
    """剥离 nuclei 占位符 (含 variables 定义的变量与内联表达式), 供指纹匹配与测试实例化"""
    return NUCLEI_VAR.sub(" ", s or "")

def split_tpl_path(tpl: str):
    """'{{BaseURL}}/api/x?a=1' -> ('/api/x', 'a=1') (按第一个裸 ? 分割)"""
    p = strip_vars(tpl)
    p = p.replace("{{BaseURL}}", "").strip()
    if "?" in p:
        path, query = p.split("?", 1)
    else:
        path, query = p, ""
    return path or "/", query

def fingerprints_in(decoded: str):
    """返回命中的 [(fname, regex)]; 指纹正则本身大小写不敏感由编译方保证"""
    hits = []
    for fname, rx in FINGERPRINTS:
        if re.search(rx, decoded, re.I):
            hits.append((fname, rx))
    return hits

RAW_ANNOTATION = re.compile(r"^@[a-z0-9_-]+(?::|\s)", re.I)

def parse_raw_request(raw: str):
    """解析单条 raw 请求 (跳过前导 @timeout 等注解行) -> 请求 dict | None"""
    lines = raw.split("\n")
    i = 0
    while i < len(lines) and (not lines[i].strip() or RAW_ANNOTATION.match(lines[i].strip())):
        i += 1
    if i >= len(lines):
        return None
    first = lines[i].split()
    if len(first) < 2:
        return None
    method = first[0].upper()
    raw_path = first[1]
    target = strip_vars(raw_path).strip()
    headers = {}
    body_lines, in_body = [], False
    for ln in lines[i + 1:]:
        if in_body:
            body_lines.append(ln); continue
        if not ln.strip():
            in_body = True; continue
        if ":" in ln:
            k, v = ln.split(":", 1); headers[k.strip()] = v.strip()
    body = "\n".join(body_lines)
    if target.startswith("http"):
        rest = target.split("://", 1)[-1]
        target = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""
    return {"method": method, "path": path or "/", "query": query, "body": body,
            "headers": headers, "raw_path": raw_path}

def collect_requests(tpl: dict):
    """枚举模板中所有 http 请求 (多 http 块 / 多 raw 变体 / 多 path 变体)"""
    http = tpl.get("http") or []
    if not isinstance(http, list):
        return []
    reqs = []
    for bi, h in enumerate(http):
        if not isinstance(h, dict):
            continue
        if isinstance(h.get("raw"), list) and h["raw"]:
            for ri, raw in enumerate(h["raw"]):
                req = parse_raw_request(raw)
                if req:
                    req.update(block=bi, index=ri)
                    reqs.append(req)
            continue
        method = (h.get("method") or "GET").upper()
        body = h.get("body") or ""
        headers = h.get("headers") or {}
        for pi, tpl_path in enumerate(h.get("path") or []):
            path, query = split_tpl_path(tpl_path)
            reqs.append({"method": method, "path": path, "query": query, "body": body,
                         "headers": headers, "raw_path": tpl_path, "block": bi, "index": pi})
    return reqs

def strip_defined_vars(req: dict, variables: dict):
    """剥离模板 variables 定义的占位符 (指纹匹配与测试实例化均基于剥离后文本)"""
    if not variables:
        return req
    extra = re.compile(r"\{\{\s*(?:%s)\s*\}\}" % "|".join(re.escape(v) for v in variables))
    return {
        **req,
        "path": extra.sub(" ", req["path"]),
        "query": extra.sub(" ", req["query"]),
        "body": extra.sub(" ", req["body"]),
        "headers": {k: extra.sub(" ", v) for k, v in req["headers"].items()},
    }

def fingerprint_hits(req: dict):
    """逐部分解码并找指纹 -> (hits_args, hits_path, hits_body, hits_header)"""
    q_dec = unquote_plus(req["query"])
    p_dec = unquote(req["path"])
    b_dec = unquote_plus(strip_vars(req["body"]))
    hits_args = fingerprints_in(q_dec)
    hits_path = fingerprints_in(p_dec)
    hits_body = fingerprints_in(b_dec)
    hits_header = fingerprints_in(strip_vars(" ".join(str(v) for v in req["headers"].values())))
    return hits_args, hits_path, hits_body, hits_header

def convert(tpl: dict):
    """单个模板 -> (状态, 规则 dict|None, 说明, 测试用例)"""
    cid = tpl.get("id", "unknown")
    info = tpl.get("info") or {}
    name = info.get("name", "")
    severity = info.get("severity", "")
    tags = set((info.get("tags") or "").split(",") if isinstance(info.get("tags"), str) else info.get("tags") or [])

    reqs = collect_requests(tpl)
    if not reqs:
        return ("SKIP", None, "无 http 请求块 (网络类/文件类模板)", [])
    variables = tpl.get("variables") or {}
    # 多请求模板 (登录/探测在前, 利用请求在后) 取指纹命中最多的请求, 同分取靠后的利用步
    best = None
    for req in reqs:
        req = strip_defined_vars(req, variables)
        hits = fingerprint_hits(req)
        n = sum(len(h) for h in hits)
        if n and (best is None or n >= best[0]):
            best = (n, req, hits)
    if best is None:
        reasons = [SKIP_HINT.get(t, "") for t in tags if t in SKIP_HINT]
        return ("SKIP", None, "利用请求无请求侧指纹 (%s) — %s" % (
            "响应侧判定型漏洞", "; ".join(r for r in reasons if r) or "纯逻辑/信息泄露"), [])
    _, req, (hits_args, hits_path, hits_body, hits_header) = best
    method, path, query, body, headers, raw_path = (req[k] for k in
        ("method", "path", "query", "body", "headers", "raw_path"))
    p_dec = unquote(path)
    all_hits = hits_args + hits_path + hits_body + hits_header

    # 端点锚定: 取 payload 之前的固定路径前缀
    anchor = ""
    if hits_path:
        # payload 在路径内 (穿越类): 锚点 = 最早指纹命中位置之前的目录前缀
        p_clean = p_dec.replace(" ", "")
        starts = [m.start() for _, rx in fingerprints_in(p_dec) for m in re.finditer(rx, p_clean, re.I)]
        if "{{" in p_clean:
            starts.append(p_clean.find("{{"))
        start = min(starts) if starts else len(p_clean)
        pre = p_clean[:start]
        if "/" in pre:
            anchor = pre[:pre.rfind("/") + 1].rstrip("/")
    else:
        seg = path.split("?")[0].replace(" ", "")
        # 端点 = 去掉明显 payload 的最后段 (含指纹/变量), 保留目录 + 文件名若无指纹
        if not fingerprints_in(seg.split("/")[-1]) and "{{" not in seg.split("/")[-1]:
            anchor = seg
        else:
            anchor = "/".join(seg.split("/")[:-1])
    if anchor and anchor != "/":
        anchor = anchor.rstrip("/")

    # 组合条件
    conds = []
    if method != "GET":
        conds.append({"cond": "method", "op": "eq", "value": method})
    if anchor and anchor != "/":
        conds.append({"cond": "uri", "op": "contains", "value": anchor})
    for field, hits in (("args", hits_args), ("body", hits_body), ("header", hits_header), ("uri", hits_path)):
        if not hits:
            continue
        if field == "header":
            # combo cond:header 语义按扫描全部头实现, 原型标注人工确认
            rx = "(?i)" + "|".join(h[1] for h in hits)
            conds.append({"cond": "header", "op": "re", "value": rx, "_note": "确认 cond:header 扫描语义"})
            continue
        if field == "uri":
            rx = "(?i)" + "|".join(h[1] for h in hits)
            conds.append({"cond": "uri", "op": "re", "value": rx})
            continue
        rx = "(?i)" + "|".join(h[1] for h in hits)
        conds.append({"cond": field, "op": "re", "value": rx})

    conf = "HIGH" if (anchor and anchor != "/") else "MEDIUM"
    meta = {
        "name": name, "severity": severity, "confidence": conf,
        "fingerprints": sorted({h[0] for h in all_hits}),
        "endpoint_anchor": anchor,
    }
    if len(reqs) > 1:
        meta["note"] = "多请求模板 (共 %d 个请求), 规则基于 http[%d] 第 %d 个请求, 其余请求需人工复核" % (
            len(reqs), req["block"], req["index"])
    rule = {
        "id": "%s (nuclei2combo draft)" % cid,
        "if": ["AND"] + conds,
        "action": "BLOCK",
    }
    rule["_meta"] = meta

    # 测试用例: 攻击 = 原始 payload (变量实例化为样例值); 正常 = 同端点参数值置换为 1
    def inst(s):
        s = s.replace("{{BaseURL}}", "")
        for var in variables.values():
            s = s.replace(var, "123")
        s = NUCLEI_VAR.sub("123", s)
        return s
    attack_url = inst(raw_path)
    if hits_path:
        # payload 在路径内: 正常用例取锚点目录本身 (路径置换参数无意义)
        normal_url = (anchor or "/") + "/"
    else:
        normal_url = attack_url.split("?")[0]
        if "?" in attack_url:
            qs = attack_url.split("?", 1)[1]
            normal_qs = re.sub(r"=[^&]*", "=1", qs)
            normal_url += "?" + normal_qs
    tests = {
        "attack": {"method": method, "url": attack_url, "body": inst(body) or None,
                   "expect": "BLOCK", "reason": "payload 含指纹: %s" % sorted({h[0] for h in all_hits})},
        "normal": {"method": method, "url": normal_url, "body": None,
                   "expect": "PASS", "reason": "同端点无指纹"},
    }
    note = "端点锚定: %s | 指纹: %s" % (anchor or "(无)", ", ".join(sorted({h[0] for h in all_hits})))
    if len(reqs) > 1:
        note += " | 请求: http[%d]#%d/%d" % (req["block"], req["index"], len(reqs))
    return (conf, rule, note, [tests])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("templates", nargs="+")
    ap.add_argument("--outdir", default=".")
    args = ap.parse_args()
    out = pathlib.Path(args.outdir); out.mkdir(parents=True, exist_ok=True)

    rules, report, skipped, all_tests = [], [], [], []
    for tp in args.templates:
        try:
            tpl = yaml.safe_load(pathlib.Path(tp).read_text(encoding="utf-8"))
            status, rule, note, tests = convert(tpl or {})
            cid = (tpl or {}).get("id", pathlib.Path(tp).stem)
        except Exception as e:
            # 单模板失败不炸整批 (流水线批量转换场景)
            report.append("| `%s` | ERROR | 解析/转换失败: %s |" % (pathlib.Path(tp).stem, str(e)[:60]))
            continue
        if rule:
            rules.append(rule)
            all_tests.append({"id": cid, "cases": tests})
            report.append("| `%s` | **%s** | %s |" % (cid, status, note))
        else:
            skipped.append((cid, note))
            report.append("| `%s` | SKIP | %s |" % (cid, note))

    draft = out / "draft_combo.jsonl"
    draft.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rules) + "\n", encoding="utf-8")
    tests_f = out / "draft_tests.json"
    tests_f.write_text(json.dumps(all_tests, ensure_ascii=False, indent=2), encoding="utf-8")
    md = out / "convert_report.md"
    md.write_text("# nuclei2combo 转换报告\n\n| 模板 | 状态 | 说明 |\n|---|---|---|\n" +
                  "\n".join(report) + "\n", encoding="utf-8")
    print("草稿规则: %d 条 -> %s" % (len(rules), draft))
    print("SKIP: %d 个 -> 见 %s" % (len(skipped), md))
    for cid, note in skipped:
        print("  SKIP %s: %s" % (cid, note[:80]))

if __name__ == "__main__":
    main()
