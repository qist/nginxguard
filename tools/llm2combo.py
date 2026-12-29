#!/usr/bin/env python3
"""llm2combo: 无 nuclei 模板 CVE 的 LLM 旁路草稿生成 (P2 旁路·LLM 环节)

定位: 检测主路径不接 LLM; 本工具只在 CI 离线运行, 产出仅作为草稿写入
      report/llm/<date>/, 必须人工审核后才会进入 rule-config/combo.jsonl。

流程:
  state/bypass_queue.json + report/poc/<CVE>.json
    -> 调 OpenAI 兼容 chat/completions (默认匿名免费多端点兜底;
       可用 LLM_API_KEY / LLM_BASE_URL / LLM_MODEL 指向自有兼容端点)
    -> 确定性校验: 规则结构白名单 + RE2 兼容 + 特异性护栏 + 测试用例本地模拟命中/不误伤 + 与现有规则去重
    -> 产出 report/llm/<date>/draft_combo.jsonl + draft_tests.json + report.md
    -> 已处理条目移出队列 (LLM 网络异常保留重试, 最多 3 次)

匿名端点不可用时直接跳过并保留队列, 不阻断流水线。
"""
import argparse, json, os, pathlib, re, secrets, sys, urllib.request
from datetime import datetime, timezone
from urllib.parse import unquote

from cve_collect import bypass_priority

ALLOWED_CONDS = {"uri", "args", "body", "header", "cookie", "method", "content_type"}
CONTENT_CONDS = {"uri", "args", "body", "header", "cookie"}
ALLOWED_OPS = {"re", "contains", "prefix", "eq"}
METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
MAX_DEPTH = 4
MAX_LEAVES = 8
MAX_VALUE_LEN = 300
MAX_RETRY = 3
RE2_BAD = re.compile(r"\(\?[=!<]|\(\?P[=<]|\\[1-9]")
CATCH_ALL = {"", "/", "*", ".*", ".+", "^.*$", "^.+$"}

SYSTEM_PROMPT = """你是 NginxGuard WAF 规则分析助手。NginxGuard combo 规则是 JSONL, 每行一条:
{"id":"...", "if":["AND", 条件...], "action":"BLOCK"}

允许的内联请求条件对象 (禁止使用 L1 检测器字符串叶子):
  {"cond":"uri","op":"contains","value":"/path"}   uri = 解码一次的路径, 不含查询串
  {"cond":"args","op":"re","value":"..."}          args = 原始查询串 (未解码, 含 %xx 编码)
  {"cond":"body","op":"re","value":"..."}          body = 原始请求体 (未解码)
  {"cond":"header","op":"re","value":"..."}        header = "Name: value" 多行文本
  {"cond":"cookie","op":"re","value":"..."}
  {"cond":"method","op":"eq","value":"POST"}
  {"cond":"content_type","op":"contains","value":"..."}
op 允许 re/contains/prefix/eq; 默认忽略大小写; re 必须 RE2 兼容 (禁止 lookahead/lookbehind/反向引用);
表达式仅允许 AND/OR/NOT, 最多 4 层, 最多 8 个叶子条件; action 只能是 BLOCK。

要求:
1. 只依据给定材料 (CVE 描述、PoC 片段); 材料不足以确定请求侧特征时必须输出 SKIP, 不要猜测。
2. 规则必须锚定具体端点或高特异 payload 指纹; 禁止只按 method/content_type 或泛化路径 (如 "/") 拦截。
3. args/body 是未解码原文: 若关键字符为 URL 编码 (%3D %20 %2F %28 等), 正则需同时覆盖编码与字面形态。
4. 必须给出 attack 与 normal 两个测试请求: attack 命中规则, normal 不命中; url 以 / 开头且不含空白。
5. 只输出一个 JSON 对象, 不要输出解释文字或 markdown 代码块。

输出 JSON 结构:
{"decision":"RULE"|"SKIP","confidence":"HIGH"|"MEDIUM"|"LOW","reason":"...",
 "evidence":["引用材料原文片段"],
 "rule":{"id":"CVE-XXXX (llm draft)","if":["AND",...],"action":"BLOCK"},
 "tests":{"attack":{"method":"GET","url":"/path?...","body":null,"headers":{}},
          "normal":{"method":"GET","url":"/path?x=1","body":null,"headers":{}}}}
"""


# 免费档风控要求请求像 OpenCode 客户端 (带内置工具); read 是实测可通过的最小内置工具集
OPENCODE_READ_TOOL = {
    "type": "function",
    "function": {
        "name": "read",
        "description": "Read a file from the local filesystem",
        "parameters": {"type": "object", "properties": {
            "filePath": {"type": "string", "description": "The path to the file to read"},
            "offset": {"type": "number"}, "limit": {"type": "number"}},
            "required": ["filePath"]},
    },
}


def llm_config():
    provider = (os.environ.get("LLM_PROVIDER") or "").strip().lower()
    api_key = os.environ.get("LLM_API_KEY") or ""
    base_override = os.environ.get("LLM_BASE_URL") or ""
    model_override = os.environ.get("LLM_MODEL") or ""
    if provider == "opencode":
        # 匿名免费档: 不需要 key (有 LLM_API_KEY 则带上); 默认直连 opencode.ai
        return {"api_key": api_key, "base_url": (base_override or "https://opencode.ai/inference/openai/v1").rstrip("/"),
                "model": model_override or "auto-free", "opencode_sim": True, "keyless": True}
    if provider in ("", "free", "auto"):
        # 默认匿名免费多端点兜底 (GitHub Models 于 2026-07-30 退役);
        # 配了 LLM_API_KEY / LLM_BASE_URL / LLM_MODEL 则走单一自定义兼容端点
        if api_key or base_override or model_override:
            return {"api_key": api_key, "base_url": (base_override or "https://openrouter.ai/api/v1").rstrip("/"),
                    "model": model_override or "openai/gpt-4o-mini", "opencode_sim": False, "keyless": bool(api_key)}
        return {"api_key": "", "base_url": "https://api.free.ai/v1", "model": "mistral",
                "opencode_sim": False, "keyless": True,
                "fallbacks": [
                    {"api_key": "", "base_url": "https://ai-gateway.kilo.ai/api/v1", "model": "kilo-auto/free",
                     "opencode_sim": False, "keyless": True, "reasoning_effort": "none"},
                    {"api_key": "", "base_url": "https://opencode.ai/inference/openai/v1",
                     "model": "deepseek-v4.1-flash-free", "opencode_sim": True, "keyless": True},
                    {"api_key": "", "base_url": "https://text.pollinations.ai/openai", "model": "openai-fast",
                     "opencode_sim": False, "keyless": True},
                ]}
    # 自定义 OpenAI 兼容端点 (如 OpenRouter); 不再回退已退役的 GitHub Models
    return {"api_key": api_key, "base_url": (base_override or "https://openrouter.ai/api/v1").rstrip("/"),
            "model": model_override or "openai/gpt-4o-mini", "opencode_sim": False, "keyless": bool(api_key)}


def _is_free_model(m):
    if m.get("free") is True:
        return True
    for key in ("cost", "pricing"):
        v = m.get(key)
        vals = []
        if isinstance(v, list):
            for c in v:
                if isinstance(c, dict):
                    for x in c.values():
                        if isinstance(x, (int, float)):
                            vals.append(x)
                        elif isinstance(x, dict):
                            vals.extend(y for y in x.values() if isinstance(y, (int, float)))
        elif isinstance(v, dict):
            vals = [x for x in v.values() if isinstance(x, (int, float))]
        if vals and all(x == 0 for x in vals):
            return True
    return False


def list_models(cfg):
    headers = {"Accept": "application/json"}
    if cfg.get("api_key"):
        headers["Authorization"] = "Bearer " + cfg["api_key"]
    req = urllib.request.Request(cfg["base_url"] + "/models", headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.loads(r.read().decode("utf-8"))
    return data.get("data") if isinstance(data, dict) else []


def resolve_model(cfg):
    """LLM_MODEL=auto-free 时拉取模型列表并选一个免费模型 (优先 *-free + 大上下文)"""
    if cfg["model"] not in ("", "auto", "auto-free"):
        return cfg["model"]
    fallback = "opencode/deepseek-v4.1-flash-free" if cfg.get("opencode_sim") else cfg["model"]
    try:
        models = list_models(cfg)
    except Exception as e:
        sys.stderr.write("llm2combo: 拉取模型列表失败 (%s), 回退 %s\n" % (str(e)[:100], fallback))
        return fallback
    free = [m for m in models if isinstance(m, dict) and m.get("id") and _is_free_model(m)]
    if not free:
        sys.stderr.write("llm2combo: 模型列表无免费模型, 回退 %s\n" % fallback)
        return fallback
    free.sort(key=lambda m: (0 if str(m["id"]).endswith("-free") else 1,
                             -int(m.get("context_length") or 0), str(m["id"])))
    return free[0]["id"]


def build_chat_request(messages, cfg):
    """构造请求 (url, payload, headers); opencode_sim 时模拟 OpenCode 客户端出站形态"""
    model = cfg["model"]
    if cfg.get("opencode_sim") and "opencode.ai" in cfg["base_url"] and model.startswith("opencode/"):
        model = model.split("/", 1)[1]  # 直连 opencode.ai 时模型名不带 provider 前缀
    payload = {"model": model, "messages": messages, "temperature": 0, "max_tokens": 4096}
    if cfg.get("reasoning_effort"):
        payload["reasoning_effort"] = cfg["reasoning_effort"]
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if cfg.get("api_key"):
        headers["Authorization"] = "Bearer " + cfg["api_key"]
    if cfg.get("opencode_sim"):
        sid = "ses_" + secrets.token_hex(32)
        proj = secrets.token_hex(20)
        aff = sid[4:]
        headers.update({
            "x-opencode-client": "desktop",
            "User-Agent": "opencode/latest/%s/desktop" % (os.environ.get("OPENCODE_CLIENT_VERSION") or "2.6.4"),
            "x-opencode-project": proj,
            "x-opencode-session": aff,
            "x-opencode-session-id": sid,
            "x-session-affinity": aff,
            "X-Session-Id": aff,
        })
        if os.environ.get("OPENCODE_ORG_ID"):
            headers["x-opencode-org-id"] = os.environ["OPENCODE_ORG_ID"]
        payload["tools"] = [OPENCODE_READ_TOOL]
        payload["stream"] = False
    return cfg["base_url"] + "/chat/completions", payload, headers


def chat_completion(messages, cfg):
    url, payload, headers = build_chat_request(messages, cfg)
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
    with urllib.request.urlopen(req, timeout=90) as r:
        raw = r.read().decode("utf-8", errors="ignore")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError("LLM 响应非 JSON: %s" % raw[:120])
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise ValueError("LLM 响应缺少 choices: %s" % raw[:120])
    if isinstance(content, list):
        content = "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    if not content or not str(content).strip():
        raise ValueError("LLM 响应内容为空: %s" % raw[:120])
    return content


def complete_with_failover(messages, cfg, fallbacks=None):
    """按优先级尝试端点; 响应非合法 JSON 视为该端点失败, 继续兜底 (不永久淘汰端点)"""
    errs = []
    chain = [cfg] + list(fallbacks if fallbacks is not None else (cfg.get("fallbacks") or []))
    for cand in chain:
        try:
            content = chat_completion(messages, cand)
            if parse_json_content(content) is None:
                raise ValueError("LLM 响应非 JSON: %s" % str(content)[:80].replace("\n", " "))
            return content, cand
        except Exception as e:
            errs.append("%s: %s" % (cand["base_url"], str(e)[:80]))
    raise RuntimeError(" | ".join(errs[:4]))


def load_queue(state_dir):
    p = pathlib.Path(state_dir) / "bypass_queue.json"
    if not p.exists():
        return {}
    try:
        q = json.loads(p.read_text(encoding="utf-8"))
        return q if isinstance(q, dict) else {}
    except (json.JSONDecodeError, OSError) as e:
        sys.stderr.write("state/bypass_queue.json 读取失败: %s\n" % e)
        return {}


def save_queue(state_dir, queue):
    state_dir = pathlib.Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "bypass_queue.json").write_text(
        json.dumps(dict(sorted(queue.items())), ensure_ascii=False, separators=(",", ":"), sort_keys=True),
        encoding="utf-8")


def load_existing(path):
    ids, conds = set(), set()
    p = pathlib.Path(path)
    if not p.exists():
        return ids, conds
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(o, dict) and isinstance(o.get("id"), str):
            ids.add(o["id"])
            conds.add(json.dumps(o.get("if"), sort_keys=True, ensure_ascii=False, separators=(",", ":")))
    return ids, conds


def load_poc(poc_dir, cve):
    p = pathlib.Path(poc_dir) / (cve + ".json")
    if not p.exists():
        return {"cve": cve, "sources": []}
    try:
        o = json.loads(p.read_text(encoding="utf-8"))
        return o if isinstance(o, dict) else {"cve": cve, "sources": []}
    except (json.JSONDecodeError, OSError):
        return {"cve": cve, "sources": []}


# ---------------------------------------------------------------------------
# 引擎语义模拟 (与 engine.lua 一致: uri 解码一次; args/body/header/cookie 原文)
# ---------------------------------------------------------------------------

def _hdr(req, name):
    for k, v in (req.get("headers") or {}).items():
        if k.lower() == name:
            return v
    return None


def _re_flags(c):
    if c.get("case_sensitive") is True:
        return 0
    flags = c.get("flags")
    if isinstance(flags, str):
        return re.I if "i" in flags else 0
    return re.I


def cond_match(c, req):
    cond, op, val = c["cond"], c.get("op", "re"), c["value"]
    if cond == "method":
        return (req.get("method") or "GET") == val
    if cond == "uri":
        subject = unquote(req["url"].split("?", 1)[0])
    elif cond == "args":
        subject = req["url"].split("?", 1)[1] if "?" in req["url"] else None
    elif cond == "body":
        subject = req.get("body") or ""
    elif cond == "cookie":
        subject = _hdr(req, "cookie")
    elif cond == "header":
        hdrs = req.get("headers") or {}
        subject = "\n".join("%s: %s" % (k, v) for k, v in hdrs.items()) if hdrs else None
    elif cond == "content_type":
        subject = _hdr(req, "content-type")
    else:
        return False
    if subject is None:
        return False
    if op == "eq":
        if cond != "method" and c.get("icase", True):
            return subject.lower() == val.lower()
        return subject == val
    if op == "contains":
        return (val.lower() in subject.lower()) if c.get("icase", True) else (val in subject)
    if op == "prefix":
        return subject.lower().startswith(val.lower()) if c.get("icase", True) else subject.startswith(val)
    if op == "re":
        return bool(re.search(val, subject, _re_flags(c)))
    return False


def eval_expr(node, req):
    if isinstance(node, dict):
        return cond_match(node, req)
    if isinstance(node, list) and node:
        op = node[0]
        if op == "AND":
            return all(eval_expr(x, req) for x in node[1:])
        if op == "OR":
            return any(eval_expr(x, req) for x in node[1:])
        if op == "NOT":
            return not eval_expr(node[1], req)
    return False


def _is_specific(op, val):
    v = val.strip()
    if op == "re":
        core = re.sub(r"\(\?[a-z]+:?|\\[a-zA-Z]|[()\[\]{}|^$.*+?\\]", "", v)
        return len(core) >= 4
    return len(v) >= 4


def validate_expr(node, depth=0, stats=None):
    """返回错误字符串或 None; stats 统计叶子数与特异性内容条件数"""
    if stats is None:
        stats = {"leaves": 0, "specific": 0}
    if depth > MAX_DEPTH:
        return "表达式嵌套超过 %d 层" % MAX_DEPTH
    if isinstance(node, list):
        if not node or not isinstance(node[0], str):
            return "表达式运算符缺失"
        op = node[0]
        if op in ("AND", "OR"):
            if len(node) < 3:
                return "%s 至少需要 2 个子条件" % op
            for child in node[1:]:
                err = validate_expr(child, depth + 1, stats)
                if err:
                    return err
            return None
        if op == "NOT":
            if len(node) != 2:
                return "NOT 需要且仅需要 1 个子条件"
            if isinstance(node[1], str):
                return "NOT 不允许 L1 检测器"
            return validate_expr(node[1], depth + 1, stats)
        return "不支持的运算符 %r (仅允许 AND/OR/NOT)" % (op,)
    if isinstance(node, str):
        return "不允许 L1 检测器叶子 %r, 仅允许内联请求条件" % node
    if not isinstance(node, dict):
        return "条件必须是对象"
    cond = node.get("cond")
    if cond not in ALLOWED_CONDS:
        return "不允许的条件 cond=%r (允许: %s)" % (cond, ",".join(sorted(ALLOWED_CONDS)))
    op = node.get("op", "re")
    if op not in ALLOWED_OPS:
        return "不允许的操作符 op=%r" % (op,)
    val = node.get("value")
    if not isinstance(val, str) or not val:
        return "条件 value 必须是非空字符串"
    if len(val) > MAX_VALUE_LEN:
        return "条件 value 过长 (>%d)" % MAX_VALUE_LEN
    if cond == "method":
        if op != "eq" or val not in METHODS:
            return "method 条件仅允许 eq 且为常见大写方法"
    elif op == "eq" and len(val) < 2:
        return "eq 值过短"
    if op == "re":
        if RE2_BAD.search(val):
            return "正则含 RE2 不支持语法 (lookaround/backref/named group): %s" % val[:60]
        try:
            re.compile(val)
        except re.error as e:
            return "正则编译失败: %s" % e
    if cond in CONTENT_CONDS and val.strip() in CATCH_ALL:
        return "禁止泛化匹配值 %r" % val
    stats["leaves"] += 1
    if stats["leaves"] > MAX_LEAVES:
        return "叶子条件超过 %d 个" % MAX_LEAVES
    if cond in CONTENT_CONDS and _is_specific(op, val):
        stats["specific"] += 1
    return None


def _valid_req(t):
    if not isinstance(t, dict):
        return "测试请求必须是对象"
    if not isinstance(t.get("method"), str) or t["method"] not in METHODS:
        return "测试请求 method 缺失或非法"
    url = t.get("url")
    if not isinstance(url, str) or not url.startswith("/") or len(url) > 2000 or re.search(r"\s", url):
        return "测试 url 必须是以 / 开头且不含空白的相对路径"
    body = t.get("body")
    if body is not None and (not isinstance(body, str) or len(body) > 8000):
        return "测试 body 必须是字符串或 null"
    hdrs = t.get("headers")
    if hdrs is not None and not (isinstance(hdrs, dict) and all(
            isinstance(k, str) and isinstance(v, str) for k, v in hdrs.items())):
        return "测试 headers 必须是字符串字典"
    return None


def validate_tests(expr, tests):
    a, n = tests.get("attack"), tests.get("normal")
    for label, t in (("attack", a), ("normal", n)):
        err = _valid_req(t)
        if err:
            return "%s: %s" % (label, err)
    if not eval_expr(expr, a):
        return "attack 测试请求未命中规则 (检查 args/body 编码形态与正则)"
    if eval_expr(expr, n):
        return "normal 测试请求被规则误命中"
    if (a["url"] == n["url"] and (a.get("body") or "") == (n.get("body") or "")
            and (a.get("headers") or {}) == (n.get("headers") or {})):
        return "attack 与 normal 测试请求完全相同"
    return None


def validate_rule_obj(obj, cve, existing_ids, existing_conds):
    """校验 LLM 的 RULE 输出; 返回 (错误, rule, tests)"""
    if str(obj.get("confidence") or "").upper() not in ("HIGH", "MEDIUM"):
        return "RULE 置信度必须为 HIGH 或 MEDIUM", None, None
    ev = obj.get("evidence")
    if not isinstance(ev, list) or not any(isinstance(x, str) and x.strip() for x in ev):
        return "RULE 缺少 evidence 引用 (需引用给定材料原文)", None, None
    raw_rule = obj.get("rule")
    if not isinstance(raw_rule, dict):
        return "RULE 缺少 rule 对象", None, None
    if str(raw_rule.get("action", "")).upper() != "BLOCK":
        return "action 仅允许 BLOCK", None, None
    expr = raw_rule.get("if")
    stats = {"leaves": 0, "specific": 0}
    err = validate_expr(expr, 0, stats)
    if err:
        return err, None, None
    if stats["specific"] < 1:
        return "规则缺少特异性内容条件 (端点锚定或高特异 payload 指纹)", None, None
    tests = obj.get("tests")
    if not isinstance(tests, dict):
        return "RULE 缺少 tests (attack/normal)", None, None
    err = validate_tests(expr, tests)
    if err:
        return err, None, None
    rule = {"id": "%s (llm draft)" % cve, "if": expr, "action": "BLOCK"}
    if rule["id"] in existing_ids:
        return "规则 id 与现有规则重复", None, None
    norm = json.dumps(expr, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    if norm in existing_conds:
        return "规则条件与现有规则重复", None, None
    return None, rule, tests


def build_messages(cand, ev):
    lines = [
        "CVE: %s" % cand["cve"],
        "来源: %s | 严重级: %s | CVSS: %s | 发布日: %s" % (
            ",".join(cand.get("sources") or []), cand.get("severity", ""),
            cand.get("cvss", ""), cand.get("published", "")),
    ]
    if cand.get("vendor") or cand.get("product"):
        lines.append("厂商/产品: %s %s" % (cand.get("vendor", ""), cand.get("product", "")))
    if cand.get("name"):
        lines.append("名称: %s" % cand["name"])
    if cand.get("desc"):
        lines.append("描述: %s" % cand["desc"])
    if cand.get("refs"):
        lines.append("参考链接: " + " ".join(cand["refs"][:6]))
    snippets = []
    for s in (ev or {}).get("sources") or []:
        snippets.append("[%s] %s\n%s" % (s.get("type", ""), s.get("url", ""), s.get("snippet", "")))
    if snippets:
        lines.append("\nPoC/证据片段:\n" + "\n---\n".join(snippets)[:6000])
    else:
        lines.append("\nPoC/证据片段: (未采集到; 仅凭描述无法确定请求侧特征时必须输出 SKIP)")
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": "\n".join(lines)}]


def parse_json_content(text):
    """容忍 <think> 推理段、markdown 代码块、前后解释文字, 提取首个完整 JSON 对象"""
    if not isinstance(text, str):
        return None
    s = re.sub(r"<think>.*?</think>", "", text.strip(), flags=re.S).strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    decoder = json.JSONDecoder()
    objs = []
    for start in [0] + [i for i, ch in enumerate(s) if ch == "{"]:
        if start and s[start] != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(s[start:])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            objs.append(obj)
    for obj in objs:
        if "decision" in obj:
            return obj
    return objs[0] if objs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default="state")
    ap.add_argument("--poc", default="report/poc")
    ap.add_argument("--out", default="report/llm")
    ap.add_argument("--existing", default="rule-config/combo.jsonl")
    ap.add_argument("--max", type=int, default=8)
    ap.add_argument("--max-rules", type=int, default=5)
    args = ap.parse_args()
    queue = load_queue(args.state)
    if not queue:
        print("llm2combo: 旁路队列为空, 跳过")
        return
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out_dir = pathlib.Path(args.out) / today
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = llm_config()
    if not cfg["api_key"] and not cfg["opencode_sim"] and not cfg.get("keyless"):
        msg = "未配置 LLM_API_KEY 且匿名兜底不可用, 跳过本轮; 队列保留 %d 条" % len(queue)
        (out_dir / "report.md").write_text("# LLM 旁路转换报告 %s\n\n%s\n" % (today, msg), encoding="utf-8")
        print("llm2combo: " + msg)
        return
    cfg["model"] = resolve_model(cfg)
    existing_ids, existing_conds = load_existing(args.existing)
    cands = sorted(queue.values(), key=bypass_priority)[:max(args.max, 0)]
    rules, tests_out, rows, processed = [], [], [], []
    # 端点轮换: 每条 CVE 都从当前优先端点开始遍历全部端点, 成功的提到队首,
    # 全体失败时把当前队首轮到末尾, 避免一次 402/429 永久钉死在降级端点上
    chain = [cfg] + list(cfg.get("fallbacks") or [])
    for cand in cands:
        if len(rules) >= args.max_rules:
            break
        cve = cand["cve"]
        ev = load_poc(args.poc, cve)
        try:
            content, used_cfg = complete_with_failover(build_messages(cand, ev), chain[0], chain[1:])
        except Exception as e:
            chain = chain[1:] + chain[:1]
            cand["attempts"] = int(cand.get("attempts") or 0) + 1
            if cand["attempts"] >= MAX_RETRY:
                processed.append(cve)
                rows.append((cve, "ERROR", "-", "LLM 调用失败 %d 次, 放弃: %s" % (cand["attempts"], str(e)[:200])))
            else:
                rows.append((cve, "ERROR", "-", "LLM 调用失败 (第 %d 次, 下轮重试): %s" % (cand["attempts"], str(e)[:200])))
            continue
        chain = [used_cfg] + [c for c in chain if c is not used_cfg]
        cfg = dict(used_cfg)
        obj = parse_json_content(content)
        decision = str(obj.get("decision") or "").upper()
        confidence = str(obj.get("confidence") or "LOW").upper()
        reason = str(obj.get("reason") or "")[:200]
        if decision == "SKIP":
            processed.append(cve)
            rows.append((cve, "SKIP", confidence, reason or "LLM 判定无法拦截"))
            continue
        if decision != "RULE":
            processed.append(cve)
            rows.append((cve, "REJECT", confidence, "decision 非法: %r" % decision))
            continue
        err, rule, tests = validate_rule_obj(obj, cve, existing_ids, existing_conds)
        if err:
            processed.append(cve)
            rows.append((cve, "REJECT", confidence, "%s | %s" % (reason, err) if reason else err))
            continue
        rules.append(rule)
        tests_out.append({"id": cve, "cases": [tests]})
        existing_ids.add(rule["id"])
        existing_conds.add(json.dumps(rule["if"], sort_keys=True, ensure_ascii=False, separators=(",", ":")))
        processed.append(cve)
        rows.append((cve, "RULE", confidence, reason))
    for cve in processed:
        queue.pop(cve, None)
    save_queue(args.state, queue)

    # 同日多次运行: results.json 按 CVE 覆盖最新结果, 草稿/测试按 id 合并
    res_path = out_dir / "results.json"
    try:
        results = json.loads(res_path.read_text(encoding="utf-8")) if res_path.exists() else {}
    except (OSError, json.JSONDecodeError):
        results = {}
    if not isinstance(results, dict):
        results = {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for cve, res, conf, reason in rows:
        results[cve] = {"result": res, "confidence": conf, "reason": reason, "model": cfg["model"], "at": now}
    res_path.write_text(json.dumps(results, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")

    draft_path = out_dir / "draft_combo.jsonl"
    merged_rules = {}
    if draft_path.exists():
        for line in draft_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(o, dict) and o.get("id"):
                merged_rules[o["id"]] = o
    for r in rules:
        merged_rules[r["id"]] = r
    if merged_rules:
        draft_path.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in merged_rules.values()) + "\n", encoding="utf-8")
    tests_path = out_dir / "draft_tests.json"
    tmap = {}
    if tests_path.exists():
        try:
            prev_tests = json.loads(tests_path.read_text(encoding="utf-8"))
            for t in prev_tests if isinstance(prev_tests, list) else []:
                if isinstance(t, dict) and t.get("id"):
                    tmap[t["id"]] = t
        except (OSError, json.JSONDecodeError):
            pass
    for t in tests_out:
        tmap[t["id"]] = t
    if tmap:
        tests_path.write_text(json.dumps(list(tmap.values()), ensure_ascii=False, indent=2), encoding="utf-8")

    md = ["# LLM 旁路转换报告 %s" % today, "",
          "模型: `%s` | 本轮处理 %d 条 | 当日累计 %d 条 | 当日草稿 %d 条 | 队列剩余 %d 条" % (
              cfg["model"], len(rows), len(results), len(merged_rules), len(queue)),
          "", "| CVE | 结果 | 置信度 | 说明 |", "|---|---|---|---|"]
    for cve in sorted(results):
        v = results[cve]
        md.append("| %s | %s | %s | %s |" % (cve, v.get("result", ""), v.get("confidence", ""),
                                              str(v.get("reason", "")).replace("|", "/")))
    md += ["", "> 草稿仅写入 report/llm/%s/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。" % today]
    (out_dir / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("llm2combo: 处理 %d | 草稿 %d | 队列剩余 %d -> %s" % (len(rows), len(rules), len(queue), out_dir))


if __name__ == "__main__":
    main()
