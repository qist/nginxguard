#!/usr/bin/env python3
"""PoC/LLM 旁路 (P2) 回归测试: 队列入队 / PoC 采集 / LLM 输出校验与端到端 (mock 上游, 无网络)

用法: python3 test/test_poc_llm.py  (退出码非 0 = 存在失败)
"""
import copy, io, json, os, pathlib, sys, tempfile
from contextlib import redirect_stdout
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import cve_collect as cc  # noqa: E402
import poc_collect as pc  # noqa: E402
import llm2combo as lc  # noqa: E402

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print("PASS", name)
        passed += 1
    else:
        print("FAIL", name, detail)
        failed += 1


# ---- Q1: 无模板新 CVE 入队 (KEV 优先 + NVD 合并), 有模板不入队 ----
st = {"bootstrap": False, "queue": {}}
kev_new = [{"cve": "CVE-2026-9001", "vendor": "Acme", "product": "App", "name": "rce",
            "date": "2026-12-20", "desc": "kev desc"}]
nvd_new = [
    {"cve": "CVE-2026-9001", "sev": "CRITICAL", "score": 9.8, "published": "2026-12-19",
     "desc": "long nvd desc", "refs": ["https://example.com/a"]},
    {"cve": "CVE-2026-9002", "sev": "HIGH", "score": 7.5, "published": "2026-12-19",
     "desc": "nvd desc 2", "refs": []},
    {"cve": "CVE-2026-9003", "sev": "CRITICAL", "score": 9.9, "published": "2026-12-19",
     "desc": "has template", "refs": []},
]
added = cc.enqueue_bypass(st, kev_new, nvd_new, {"CVE-2026-9003": ["http/cves/2026/x.yaml"]}, "2026-12-20")
check("Q1 仅无模板 CVE 入队", sorted(added) == ["CVE-2026-9001", "CVE-2026-9002"], repr(sorted(added)))
c1 = st["queue"]["CVE-2026-9001"]
check("Q1 KEV+NVD 元数据合并",
      c1["kev"] is True and c1["severity"] == "CRITICAL" and c1["desc"] == "long nvd desc"
      and c1["vendor"] == "Acme" and c1["refs"] == ["https://example.com/a"], repr(c1))
check("Q1 优先级排序 KEV 优先",
      cc.bypass_priority(c1) < cc.bypass_priority(st["queue"]["CVE-2026-9002"]))
check("Q1 bootstrap 不入队",
      cc.enqueue_bypass({"bootstrap": True, "queue": {}}, kev_new, nvd_new, {}, "2026-12-20") == {})
st2 = {"bootstrap": False, "queue": {"CVE-2025-0001": {"cve": "CVE-2025-0001", "added": "2026-01-01"}}}
cc.enqueue_bypass(st2, [], [], {}, "2026-12-20")
check("Q1 过期队列清理", "CVE-2025-0001" not in st2["queue"])

# ---- P1: 公网 URL 校验 ----
check("P1 拒绝私网/回环/非 http",
      not pc.is_public_url("http://127.0.0.1/x") and not pc.is_public_url("http://10.0.0.1/x")
      and not pc.is_public_url("http://localhost/x") and not pc.is_public_url("file:///etc/passwd"))
check("P1 允许公网", pc.is_public_url("https://raw.githubusercontent.com/trickest/cve/main/2026/CVE-2026-9001.md"))

# ---- P2: 多源采集 + 总片段预算 ----
CALLS = []


def fake_get(url, timeout=10, max_bytes=200000, headers=None):
    CALLS.append(url)
    if "trickest/cve" in url:
        return 200, "# CVE-2026-9001\nPoC: curl -X POST /api/run -d 'cmd=id' exploit details here " * 5
    if "PoC-in-GitHub" in url:
        return 200, json.dumps([{"repo": "https://github.com/x/poc", "description": "exploit for CVE-2026-9001"}])
    if "api.github.com/search/code" in url:
        return 200, json.dumps({"items": [{"html_url": "https://github.com/a/b/blob/main/poc.py",
                                           "text_matches": [{"fragment": "requests.post('/api/run', data={'cmd':'id'})"}]}]})
    if "example.com" in url:
        return 200, "<html><body><h1>Advisory</h1><p>The exploit sends POST /api/run with cmd=id payload.</p></body></html>"
    return None


real_get = pc.http_get
pc.http_get = fake_get
ev = pc.collect_for_cve({"cve": "CVE-2026-9001", "refs": ["https://example.com/advisory", "http://127.0.0.1/secret"]},
                        token="t")
types = [s["type"] for s in ev["sources"]]
check("P2 聚合多源证据",
      "trickest-cve" in types and "nomi-poc" in types and "github-code" in types and "reference" in types,
      repr(types))
check("P2 不请求私网引用", all("127.0.0.1" not in u for u in CALLS))
check("P2 片段总预算受限", sum(len(s["snippet"]) for s in ev["sources"]) <= pc.TOTAL_SNIPPET_MAX)
pc.http_get = real_get

# ---- L1: 规则校验 ----
GOOD = {
    "decision": "RULE", "confidence": "HIGH", "reason": "端点 + 指纹",
    "evidence": ["POST /api/run cmd=id"],
    "rule": {"id": "CVE-2026-9001 (llm draft)", "if": ["AND",
                                                         {"cond": "method", "op": "eq", "value": "POST"},
                                                         {"cond": "uri", "op": "contains", "value": "/api/run"},
                                                         {"cond": "body", "op": "re",
                                                          "value": "(?i)cmd=(?:id|whoami|cat)"}], "action": "BLOCK"},
    "tests": {
        "attack": {"method": "POST", "url": "/api/run", "body": "cmd=id"},
        "normal": {"method": "POST", "url": "/api/run", "body": "cmd=hello"}},
}
err, rule, tests = lc.validate_rule_obj(GOOD, "CVE-2026-9001", set(), set())
check("L1 合法规则通过校验",
      err is None and rule["id"] == "CVE-2026-9001 (llm draft)" and rule["action"] == "BLOCK", repr(err))


def bad(mut):
    o = copy.deepcopy(GOOD)
    mut(o)
    return o


for name, mut in [
    ("lookbehind 拒绝", lambda o: o["rule"]["if"][3].update({"value": "(?i)(?<=a)cmd=id"})),
    ("泛化 uri 拒绝", lambda o: o["rule"]["if"][1].update({"value": "/"})),
    ("attack 不命中拒绝", lambda o: o["tests"]["attack"].update({"body": "cmd=hello"})),
    ("normal 误命中拒绝", lambda o: o["tests"]["normal"].update({"body": "cmd=cat /etc/passwd"})),
    ("L1 检测器叶子拒绝", lambda o: o["rule"]["if"].append("post")),
    ("未知 cond 拒绝", lambda o: o["rule"]["if"][1].update({"cond": "ip"})),
    ("action 非 BLOCK 拒绝", lambda o: o["rule"].update({"action": "LOG"})),
    ("缺少 evidence 拒绝", lambda o: o.pop("evidence")),
    ("LOW 置信度拒绝", lambda o: o.update({"confidence": "LOW"})),
]:
    e, r, t = lc.validate_rule_obj(bad(mut), "CVE-2026-9001", set(), set())
    check("L1 " + name, e is not None and r is None, repr(e))

e, r, t = lc.validate_rule_obj(GOOD, "CVE-2026-9001", {"CVE-2026-9001 (llm draft)"}, set())
check("L1 id 重复拒绝", e is not None)
norm = json.dumps(GOOD["rule"]["if"], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
e, r, t = lc.validate_rule_obj(GOOD, "CVE-2026-9001", set(), {norm})
check("L1 条件重复拒绝", e is not None)

# ---- L2: 端到端 (mock LLM): RULE / SKIP / 无凭据 / 网络异常重试 ----
tmp = pathlib.Path(tempfile.mkdtemp())
state, poc = tmp / "state", tmp / "poc"
state.mkdir()
poc.mkdir()
cand = {"cve": "CVE-2026-9001", "sources": ["nvd"], "kev": False, "severity": "HIGH", "cvss": 7.5,
        "published": "2026-12-19", "vendor": "", "product": "", "name": "rce", "desc": "test",
        "refs": [], "added": "2026-12-20"}
(poc / "CVE-2026-9001.json").write_text(json.dumps({
    "cve": "CVE-2026-9001", "sources": [{"type": "reference", "url": "https://x", "snippet": "POST /api/run cmd=id"}]}))
existing = tmp / "combo.jsonl"
existing.write_text("")
real_chat = lc.chat_completion
real_env = dict(os.environ)
os.environ["LLM_API_KEY"] = "test-key"
os.environ["LLM_MODEL"] = "mock-model"


def run_llm(out_name):
    out = tmp / out_name
    sys.argv = ["llm2combo.py", "--state", str(state), "--poc", str(poc), "--out", str(out),
                "--existing", str(existing)]
    with redirect_stdout(io.StringIO()):
        lc.main()
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return out / today


lc.save_queue(state, {"CVE-2026-9001": cand})
lc.chat_completion = lambda messages, cfg: json.dumps(GOOD)
d = run_llm("out-rule")
draft = d / "draft_combo.jsonl"
check("L2 RULE 写出草稿",
      draft.exists() and json.loads(draft.read_text().strip())["id"] == "CVE-2026-9001 (llm draft)")
check("L2 RULE 移出队列", lc.load_queue(state) == {})
check("L2 报告生成", (d / "report.md").exists() and "RULE" in (d / "report.md").read_text())

lc.save_queue(state, {"CVE-2026-9001": cand})
lc.chat_completion = lambda messages, cfg: json.dumps({"decision": "SKIP", "confidence": "HIGH", "reason": "响应侧漏洞"})
d = run_llm("out-skip")
check("L2 SKIP 移出队列且不写草稿",
      lc.load_queue(state) == {} and not (d / "draft_combo.jsonl").exists() and "SKIP" in (d / "report.md").read_text())

lc.save_queue(state, {"CVE-2026-9001": cand})
os.environ.pop("LLM_API_KEY")
os.environ.pop("GITHUB_TOKEN", None)
d = run_llm("out-nokey")
check("L2 无凭据保留队列", "CVE-2026-9001" in lc.load_queue(state))

os.environ["LLM_API_KEY"] = "test-key"


def boom(messages, cfg):
    raise RuntimeError("timeout")


lc.chat_completion = boom
d = run_llm("out-err")
q = lc.load_queue(state)
check("L2 网络异常保留队列并记 attempts", q.get("CVE-2026-9001", {}).get("attempts") == 1)

# ---- L3: opencode 免费模型选择 + 客户端模拟出站形态 ----
real_list = lc.list_models
lc.list_models = lambda cfg: [
    {"id": "opencode/paid-model", "context_length": 400000},
    {"id": "opencode/deepseek-v4.1-flash-free", "free": True, "context_length": 200000},
    {"id": "opencode/big-pickle", "cost": [{"input": 0, "output": 0}], "context_length": 100000},
]
cfg = {"api_key": "", "base_url": "https://opencode.ai/inference/openai/v1", "model": "auto-free", "opencode_sim": True}
picked = lc.resolve_model(cfg)
check("L3 auto-free 选择免费模型", picked == "opencode/deepseek-v4.1-flash-free", repr(picked))
url, payload, headers = lc.build_chat_request([{"role": "user", "content": "hi"}], {**cfg, "model": picked})
check("L3 opencode 客户端头已模拟",
      headers.get("x-opencode-client") == "desktop" and headers.get("x-opencode-session-id", "").startswith("ses_")
      and headers.get("User-Agent", "").startswith("opencode/latest/") and "Authorization" not in headers,
      repr(sorted(headers)))
check("L3 免费档内置 read 工具已带",
      payload.get("stream") is False and any(t.get("function", {}).get("name") == "read" for t in payload.get("tools", [])),
      repr(payload.get("tools")))
check("L3 直连 opencode.ai 去掉 provider 前缀", payload.get("model") == "deepseek-v4.1-flash-free", repr(payload.get("model")))
url2, payload2, headers2 = lc.build_chat_request([{"role": "user", "content": "hi"}],
                                               {"api_key": "k", "base_url": "http://127.0.0.1:2810/v1",
                                                "model": "opencode/deepseek-v4.1-flash-free", "opencode_sim": False})
check("L3 经 janus 保留完整模型名与鉴权",
      payload2.get("model") == "opencode/deepseek-v4.1-flash-free"
      and headers2.get("Authorization") == "Bearer k" and "tools" not in payload2, repr(payload2.get("model")))
lc.list_models = real_list

# ---- L4: 非 JSON 响应兜底 + 推理文本解析 ----
check("L4 <think> 推理段 + 尾部说明中抽出 decision",
      (lc.parse_json_content('<think>让我思考 {"a":1}</think>\n```json\n{"decision":"SKIP","reason":"无特征"}\n```\n以上') or {}).get("decision") == "SKIP")
check("L4 纯非 JSON 返回 None", lc.parse_json_content("HTTP 402 Payment Required") is None)

primary = {"api_key": "", "base_url": "https://a.example/v1", "model": "m1"}
backup = {"api_key": "", "base_url": "https://b.example/v1", "model": "m2"}
seen = []
real_failover = lc.complete_with_failover


def flaky(messages, cfg):
    seen.append(cfg["base_url"])
    if cfg["base_url"] == primary["base_url"]:
        return "模型正在思考, 未输出合法 JSON"
    return json.dumps({"decision": "SKIP", "confidence": "HIGH", "reason": "ok"})


lc.chat_completion = flaky
content, used = lc.complete_with_failover([], primary, [backup])
check("L4 非 JSON 响应自动切兜底端点",
      used is backup and json.loads(content)["decision"] == "SKIP" and len(seen) == 2, repr(seen))

lc.chat_completion = lambda messages, cfg: "完全不是 JSON"
try:
    lc.complete_with_failover([], primary, [backup])
    check("L4 全端点非 JSON 抛错保留重试", False)
except RuntimeError:
    check("L4 全端点非 JSON 抛错保留重试", True)

# 端点轮换: 主端点 402 后优先切兜底, 但主端点仍留在链中, 不永久钉死/丢弃
chains = []
real_llm_config = lc.llm_config
real_complete = lc.complete_with_failover


def spy(messages, first, fallbacks=None):
    chains.append([first["base_url"]] + [c["base_url"] for c in (fallbacks or [])])
    return real_complete(messages, first, fallbacks)


def partial_fail(messages, cfg):
    if cfg["base_url"] == primary["base_url"]:
        raise RuntimeError("HTTP Error 402: Payment Required")
    return json.dumps(GOOD)


lc.complete_with_failover = spy
lc.chat_completion = partial_fail
lc.llm_config = lambda: {**primary, "model": "m1", "opencode_sim": False,
                         "keyless": True, "fallbacks": [backup]}
lc.save_queue(state, {"CVE-2026-9001": cand, "CVE-2026-9002": {**cand, "cve": "CVE-2026-9002"}})
d = run_llm("out-rotate")
check("L4 端点失败后轮换而非永久钉死", len(chains) == 2 and chains[0][0] == primary["base_url"]
      and chains[1][0] == backup["base_url"] and primary["base_url"] in chains[1], repr(chains))
check("L4 轮换后兜底端点仍产出草稿", (d / "draft_combo.jsonl").exists())
lc.complete_with_failover = real_complete
lc.llm_config = real_llm_config

lc.chat_completion = real_chat
os.environ.clear()
os.environ.update(real_env)
print("----")
print("pass=%d fail=%d" % (passed, failed))
sys.exit(1 if failed else 0)
