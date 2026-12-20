#!/usr/bin/env python3
"""poc_collect: 无 nuclei 模板高危 CVE 的 PoC 证据采集 (P2 旁路·PoC 环节, 确定性无 LLM)

输入: state/bypass_queue.json (cve_collect 入队的无模板高危 CVE)
对按优先级排序的前 N 条候选依次采集:
  1) 公开 PoC 聚合仓 raw 直取: trickest/cve, nomi-sec/PoC-in-GitHub
  2) GitHub code search (存在 GITHUB_TOKEN 时): 取 text_matches 片段
  3) NVD/厂商引用页: 抓取正文并抽取含 CVE/HTTP 请求/exploit 的片段
产出:
  report/poc/<CVE>.json   每 CVE 的证据来源与片段 (供 llm2combo 使用与人工复核)
  report/poc/summary.md   本轮采集汇总

约束:
  - 仅 http(s) 公网地址; 单请求超时/体积上限; 任一来源失败不影响其余来源
  - 只采集证据, 不生成/不修改规则
"""
import argparse, html, ipaddress, json, os, pathlib, re, sys, urllib.parse, urllib.request
from datetime import datetime, timezone

from cve_collect import bypass_priority

HDRS = {"User-Agent": "nginxguard-poc-collector/1.0 (rule-pipeline)"}
MAX_BYTES = 200_000
SNIPPET_MAX = 600
TOTAL_SNIPPET_MAX = 6000
REF_SKIP_HOSTS = ("nvd.nist.gov", "www.cve.org", "cve.org", "cve.mitre.org", "www.first.org", "first.org")
KW_RX = re.compile(r"(?i)cve-\d{4}-\d{4,7}|curl\s|https?://|POST\s+/|GET\s+/|payload|exploit|"
                   r"proof.of.concept|\bpoc\b|request|vulnerab|injection|traversal|xss|\brce\b")
TAG_RX = re.compile(r"(?is)<(script|style)[^>]*>.*?</\1>|<[^>]+>")
WS_RX = re.compile(r"[ \t\r\f\v]+")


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


def is_public_url(url):
    try:
        u = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    host = u.hostname.lower()
    if host == "localhost" or host.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    except ValueError:
        pass
    return True


def http_get(url, timeout=10, max_bytes=MAX_BYTES, headers=None):
    """抓取公网 URL -> (status, text) | None; 失败返回 None 不抛异常"""
    if not is_public_url(url):
        return None
    h = dict(HDRS)
    if headers:
        h.update(headers)
    try:
        req = urllib.request.Request(url, headers=h)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(max_bytes + 1)
            if len(data) > max_bytes:
                data = data[:max_bytes]
            return r.status, data.decode("utf-8", errors="ignore")
    except Exception as e:
        sys.stderr.write("poc: fetch %s 失败: %s\n" % (url[:120], str(e)[:100]))
        return None


def strip_html(text):
    text = TAG_RX.sub(" ", text)
    text = html.unescape(text)
    lines = [WS_RX.sub(" ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def extract_snippets(text, limit=3):
    """抽取含 CVE/HTTP 请求/exploit 关键词的行及其相邻上下文"""
    out, lines = [], text.splitlines()
    for i, ln in enumerate(lines):
        if KW_RX.search(ln):
            snip = " ".join(lines[max(0, i - 1):min(len(lines), i + 2)]).strip()
            if len(snip) > SNIPPET_MAX:
                snip = snip[:SNIPPET_MAX] + "…"
            if snip and snip not in out:
                out.append(snip)
        if len(out) >= limit:
            break
    return out


def collect_trickest(cve):
    parts = cve.split("-")
    if len(parts) < 2:
        return []
    url = "https://raw.githubusercontent.com/trickest/cve/main/%s/%s.md" % (parts[1], cve)
    r = http_get(url, timeout=8)
    if not r or r[0] != 200 or len(r[1].strip()) <= 40:
        return []
    return [{"type": "trickest-cve", "url": url, "snippet": r[1].strip()[:1500]}]


def collect_nomi(cve):
    parts = cve.split("-")
    if len(parts) < 2:
        return []
    url = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/%s/%s.json" % (parts[1], cve)
    r = http_get(url, timeout=8)
    if not r or r[0] != 200:
        return []
    try:
        data = json.loads(r[1])
    except json.JSONDecodeError:
        return []
    items = data if isinstance(data, list) else [data]
    lines = []
    for it in items[:5]:
        if isinstance(it, dict):
            repo = it.get("repo") or it.get("html_url") or it.get("name") or ""
            desc = it.get("description") or ""
            lines.append(("%s %s" % (repo, desc)).strip())
    if not lines:
        return []
    return [{"type": "nomi-poc", "url": url, "snippet": "\n".join(lines)[:1200]}]


def collect_gh_code(cve, token):
    if not token:
        return []
    url = "https://api.github.com/search/code?q=%s&per_page=5" % urllib.parse.quote('"%s"' % cve)
    r = http_get(url, timeout=10, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github.text-match+json",
    })
    if not r or r[0] != 200:
        return []
    try:
        data = json.loads(r[1])
    except json.JSONDecodeError:
        return []
    out = []
    for it in (data.get("items") or [])[:3]:
        frags = [(tm.get("fragment") or "").strip()[:400] for tm in it.get("text_matches") or []]
        snip = "\n".join(f for f in frags if f)[:1200] or (it.get("html_url") or "")
        out.append({"type": "github-code", "url": it.get("html_url") or url, "snippet": snip})
    return out


def collect_reference(cand):
    out = []
    for url in (cand.get("refs") or [])[:3]:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if host in REF_SKIP_HOSTS or not is_public_url(url):
            continue
        r = http_get(url)
        if not r or r[0] != 200 or len(r[1]) < 80:
            continue
        head = r[1][:1000].lower()
        text = strip_html(r[1]) if ("<html" in head or "<body" in head) else r[1]
        snippets = extract_snippets(text, limit=3)
        if snippets:
            out.append({"type": "reference", "url": url, "snippet": "\n".join(snippets)[:SNIPPET_MAX * 2]})
    return out


def collect_for_cve(cand, token=""):
    cve = cand["cve"]
    sources = []
    for fn in (collect_trickest, collect_nomi):
        try:
            sources += fn(cve)
        except Exception as e:
            sys.stderr.write("poc: %s %s 失败: %s\n" % (cve, fn.__name__, str(e)[:80]))
    try:
        sources += collect_gh_code(cve, token)
    except Exception as e:
        sys.stderr.write("poc: %s github search 失败: %s\n" % (cve, str(e)[:80]))
    try:
        sources += collect_reference(cand)
    except Exception as e:
        sys.stderr.write("poc: %s reference 失败: %s\n" % (cve, str(e)[:80]))
    # 总片段预算, 防止 prompt 过大
    total, capped = 0, []
    for s in sources:
        snip = s.get("snippet") or ""
        if total + len(snip) > TOTAL_SNIPPET_MAX:
            snip = snip[:max(0, TOTAL_SNIPPET_MAX - total)]
        if not snip:
            continue
        s["snippet"] = snip
        capped.append(s)
        total += len(snip)
        if total >= TOTAL_SNIPPET_MAX:
            break
    return {"cve": cve, "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sources": capped}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default="state")
    ap.add_argument("--out", default="report/poc")
    ap.add_argument("--max", type=int, default=8)
    args = ap.parse_args()
    queue = load_queue(args.state)
    if not queue:
        print("poc_collect: 旁路队列为空, 跳过")
        return
    cands = sorted(queue.values(), key=bypass_priority)[:max(args.max, 0)]
    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GITHUB_TOKEN") or ""
    rows = []
    for cand in cands:
        try:
            ev = collect_for_cve(cand, token)
        except Exception as e:
            ev = {"cve": cand["cve"], "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "sources": [], "error": str(e)[:100]}
        (out_dir / (cand["cve"] + ".json")).write_text(
            json.dumps(ev, ensure_ascii=False, indent=1), encoding="utf-8")
        rows.append((cand, ev))
        print("poc_collect: %s 来源 %d 条" % (cand["cve"], len(ev.get("sources") or [])))
    md = ["# PoC 证据采集汇总", "", "| CVE | 优先级 | 来源数 | 来源类型 |", "|---|---|---|---|"]
    for cand, ev in rows:
        srcs = ev.get("sources") or []
        types = ", ".join(sorted({s.get("type", "") for s in srcs})) or "无"
        prio = "KEV" if cand.get("kev") else (cand.get("severity") or "-")
        md.append("| %s | %s | %d | %s |" % (cand["cve"], prio, len(srcs), types))
    (out_dir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
