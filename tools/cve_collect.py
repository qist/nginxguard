#!/usr/bin/env python3
"""cve_collect: 每日 CVE 情报采集 (P1 流水线·发现器环节, 确定性无 LLM)

源与分工:
- nuclei-templates 浅克隆 → 规则生成主源: 新增模板 diff → new_templates.txt → nuclei2combo
- CISA KEV JSON feed      → 官方发现器: 新增 KEV CVE → 回查 nuclei cve-map
- NVD 2.0 API 近 N 天 HIGH/CRITICAL → 官方发现器 → 回查 cve-map

产出:
- report/daily_YYYY-MM-DD.md  每日报告 (行动项: 已有模板→看 draft / 无模板→人工·LLM 旁路)
- report/daily_report.md      固定文件名副本 (供 workflow PR body 引用)
- report/new_templates.txt    新增模板绝对路径清单 (供 xargs -r nuclei2combo, 空文件=无新增)
- state/seen_nuclei.txt kev_cves.json nvd_cves.json  增量基线 (随 PR 提交)

设计约束:
- 首次运行 (无 state) = 基线模式: 只记录存量现状, 不产生转换行动项, 避免 30k 模板巨型 PR
- cve_map (CVE→模板关联) 每次全量重建, 仅内存使用不落盘, 避免仓库膨胀
- cve_map 用宽松正则从模板全文提取 CVE, 描述提及的 CVE 也计入 (发现器允许偏宽)
- 单源获取失败不阻断: 报告中标注失败, 下轮自动重试补 diff
"""
import argparse, json, pathlib, re, sys, time, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RX = re.compile(r"(?i)cve-\d{4}-\d{4,7}")
HDRS = {"User-Agent": "nginxguard-cve-collector/1.0 (rule-pipeline)"}
MAX_NEW_TPL = 200  # 单日转换模板上限, 超出截断防巨型 PR
MAX_BYPASS_QUEUE = 100  # PoC/LLM 旁路待分析队列上限
BYPASS_TTL_DAYS = 30    # 队列条目最长保留天数


def http_json(url, timeout=60):
    req = urllib.request.Request(url, headers=HDRS)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def load_state(state_dir: pathlib.Path):
    seen_p = state_dir / "seen_nuclei.txt"
    corrupted = []

    def rj(name, default):
        p = state_dir / name
        if not p.exists():
            return default
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            corrupted.append(name)
            sys.stderr.write("state/%s 损坏 (%s), 降级为基线模式重建\n" % (name, e))
            return default

    kev = rj("kev_cves.json", [])
    nvd = rj("nvd_cves.json", {})
    # 旁路队列独立自愈: 损坏只重置队列, 不影响基线判定
    queue = {}
    qp = state_dir / "bypass_queue.json"
    if qp.exists():
        try:
            q = json.loads(qp.read_text(encoding="utf-8"))
            if isinstance(q, dict):
                queue = q
            else:
                sys.stderr.write("state/bypass_queue.json 结构异常, 重置为空\n")
        except (json.JSONDecodeError, OSError) as e:
            sys.stderr.write("state/bypass_queue.json 损坏 (%s), 重置为空\n" % e)
    return {
        # 任一 state 损坏 → 整体降级 bootstrap: 基线重建幂等, 自愈安全且避免增量误倾倒
        "bootstrap": (not seen_p.exists()) or bool(corrupted),
        "seen_nuclei": ({l.strip() for l in seen_p.read_text(encoding="utf-8").splitlines() if l.strip()}
                        if seen_p.exists() else set()),
        "kev": set(kev),
        "nvd": dict(nvd),  # {cve: 首见日期}
        "queue": queue,    # 无 nuclei 模板待 PoC/LLM 旁路分析的 CVE
    }


def save_state(state_dir: pathlib.Path, st):
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "seen_nuclei.txt").write_text(
        "\n".join(sorted(st["seen_nuclei"])) + "\n", encoding="utf-8")
    (state_dir / "kev_cves.json").write_text(
        json.dumps(sorted(st["kev"]), separators=(",", ":")), encoding="utf-8")
    (state_dir / "nvd_cves.json").write_text(
        json.dumps(dict(sorted(st["nvd"].items())), separators=(",", ":"), sort_keys=True), encoding="utf-8")
    (state_dir / "bypass_queue.json").write_text(
        json.dumps(dict(sorted(st.get("queue", {}).items())), ensure_ascii=False,
                   separators=(",", ":"), sort_keys=True), encoding="utf-8")


def scan_nuclei(repo_root: pathlib.Path):
    """扫描 http/cves/**, 返回 (模板相对路径列表, CVE→模板映射)"""
    tpl_paths, cve_map = [], {}
    base = repo_root / "http" / "cves"
    if not base.is_dir():
        raise SystemExit("nuclei-templates 仓库结构异常: 缺少 http/cves/")
    for p in base.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in (".yaml", ".yml"):
            continue
        tpl_paths.append(p.relative_to(repo_root).as_posix())
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in CVE_RX.finditer(text):
            cve_map.setdefault(m.group(0).upper(), []).append(tpl_paths[-1])
    return tpl_paths, cve_map


def fetch_kev(st):
    """返回 (新增 KEV 列表, feed 总量); 结构异常显式报错, 避免静默当 0 新增"""
    data = http_json(KEV_URL)
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise ValueError("KEV feed 结构异常 (vulnerabilities 缺失或为空)")
    known = st["kev"]
    new = []
    for v in vulns:
        cve = (v.get("cveID") or "").upper()
        if cve and cve not in known:
            new.append({
                "cve": cve,
                "vendor": v.get("vendorProject") or "",
                "product": v.get("product") or "",
                "name": (v.get("vulnerabilityName") or "")[:70],
                "date": v.get("dateAdded") or "",
                "desc": (v.get("shortDescription") or "")[:2000],
            })
    return new, len(vulns)


def _parse_nvd_items(vulns, sev):
    """解析一页 NVD CVE 记录"""
    out = []
    for it in vulns:
        c = it.get("cve") or {}
        cid = (c.get("id") or "").upper()
        if not cid:
            continue
        desc = ""
        for d in c.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value") or ""
                break
        score = ""
        mets = c.get("metrics") or {}
        for mk in ("cvssMetricV31", "cvssMetricV30"):
            arr = mets.get(mk) or []
            if arr:
                score = arr[0].get("cvssData", {}).get("baseScore", "")
                break
        refs = [r.get("url") for r in (c.get("references") or [])
                if isinstance(r, dict) and str(r.get("url", "")).startswith("http")][:8]
        out.append({"cve": cid, "sev": sev, "score": score,
                    "published": (c.get("published") or "")[:10],
                    "desc": desc[:2000], "refs": refs})
    return out


def fetch_nvd(days: int):
    """近 N 天新增/修改的 CRITICAL/HIGH CVE; 按 totalResults 分页拉全 (无 key 限速 5 req/30s)"""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=max(days, 1))
    iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    items = []
    for sev in ("CRITICAL", "HIGH"):
        start_index, page, total = 0, 0, 1
        while start_index < total and page < 25:  # 25 页(5万条)上限, 防御异常响应
            q = urllib.parse.urlencode({
                "lastModStartDate": iso(start),
                "lastModEndDate": iso(end),
                "cvssV3Severity": sev,
                "startIndex": start_index,
                "resultsPerPage": 2000,
            })
            data = None
            for attempt in range(2):
                try:
                    data = http_json(NVD_URL + "?" + q)
                    break
                except Exception as e:
                    if attempt == 0:
                        time.sleep(12)
                    else:
                        sys.stderr.write("NVD %s startIndex=%d 获取失败: %s\n" % (sev, start_index, e))
            if not data:
                break
            total = data.get("totalResults") or 0
            vulns = data.get("vulnerabilities") or []
            if not vulns:
                break
            items.extend(_parse_nvd_items(vulns, sev))
            start_index += len(vulns)
            page += 1
            time.sleep(7)
        if start_index < total:
            sys.stderr.write("NVD %s 分页未拉全: %d/%d\n" % (sev, start_index, total))
        time.sleep(7)
    return items


def tpl_col(cve, cve_map):
    hits = cve_map.get(cve)
    if hits:
        return "`%s`" % hits[0] + (" 等 %d 个" % len(hits) if len(hits) > 1 else "")
    return "无 → 待 PoC/LLM"


SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def bypass_priority(cand):
    """旁路处理优先级: KEV 优先, 其次 CRITICAL > HIGH, 同分高 CVSS 优先"""
    try:
        score = float(cand.get("cvss") or 0)
    except (TypeError, ValueError):
        score = 0.0
    return (0 if cand.get("kev") else 1, SEV_RANK.get(cand.get("severity") or "", 9),
            -score, cand.get("cve", ""))


def enqueue_bypass(st, kev_new, nvd_new, cve_map, today):
    """无 nuclei 模板的新增高危 CVE 入旁路队列 (供 poc_collect / llm2combo 消费)"""
    if st["bootstrap"]:
        return {}
    kev_by = {k["cve"]: k for k in kev_new}
    nvd_by = {i["cve"]: i for i in nvd_new}
    added = {}
    for cve in sorted(set(kev_by) | set(nvd_by)):
        if cve_map.get(cve):
            continue
        k, n = kev_by.get(cve), nvd_by.get(cve)
        desc = (n or {}).get("desc") or (k or {}).get("desc") or ""
        added[cve] = {
            "cve": cve,
            "sources": [s for s, v in (("kev", k), ("nvd", n)) if v],
            "kev": bool(k),
            "severity": (n or {}).get("sev") or ("HIGH" if k else ""),
            "cvss": (n or {}).get("score", ""),
            "published": (n or {}).get("published", ""),
            "vendor": (k or {}).get("vendor", ""),
            "product": (k or {}).get("product", ""),
            "name": (k or {}).get("name", ""),
            "desc": desc[:2000],
            "refs": (n or {}).get("refs") or [],
            "added": today,
        }
    queue = st.setdefault("queue", {})
    # 已有 nuclei 模板的条目不再走旁路 (模板来源更权威)
    queue = {c: v for c, v in queue.items() if not cve_map.get(c)}
    queue.update(added)
    # 过期清理 + 超上限按优先级保留 (待办队列, 已处理条目由 llm2combo 移除)
    cutoff = (datetime.strptime(today, "%Y-%m-%d") - timedelta(days=BYPASS_TTL_DAYS)).strftime("%Y-%m-%d")
    queue = {c: v for c, v in queue.items() if (v.get("added") or today) >= cutoff}
    if len(queue) > MAX_BYPASS_QUEUE:
        keep = sorted(queue.values(), key=bypass_priority)[:MAX_BYPASS_QUEUE]
        queue = {c["cve"]: c for c in keep}
    st["queue"] = queue
    return added


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nuclei-repo", required=True, help="nuclei-templates 本地克隆路径")
    ap.add_argument("--state", default="state")
    ap.add_argument("--out", default="report")
    ap.add_argument("--nvd-days", type=int, default=2)
    args = ap.parse_args()
    state_dir, out_dir = pathlib.Path(args.state), pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    st = load_state(state_dir)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rep = ["# 每日 CVE 情报报告 %s" % today, "",
           "模式: **%s**" % ("基线建立 (仅记录存量, 不产生行动项)" if st["bootstrap"] else "增量"), ""]

    # ---- 1) nuclei 模板 diff (规则生成主源) ----
    tpl_paths, cve_map = scan_nuclei(pathlib.Path(args.nuclei_repo))
    all_new = sorted(t for t in tpl_paths if t not in st["seen_nuclei"])
    truncated = len(all_new) > MAX_NEW_TPL
    if st["bootstrap"]:
        # 基线: 全部存量记为已见, 不产出转换清单 (new_templates.txt 写空, xargs -r 自动跳过)
        new_tpls = []
        st["seen_nuclei"] = set(tpl_paths)
    else:
        # 增量: 已见 = 当前清单 - 截断未处理部分; 超出 200 的模板下轮继续消化, 不永久丢失
        new_tpls = all_new[:MAX_NEW_TPL]
        st["seen_nuclei"] = set(tpl_paths) - set(all_new[len(new_tpls):])
    rep += ["## 1. nuclei 新增模板 (规则生成主源): %d 条" % len(all_new), ""]
    if st["bootstrap"]:
        rep += ["首次运行: %d 个存量模板记为基线, 不转换。" % len(tpl_paths), ""]
    elif new_tpls:
        rep += ["| 模板 |", "|---|"]
        rep += ["| `%s` |" % t for t in new_tpls]
        rep += ["", "CI 已执行转换, 草稿见 `report/draft/`;", "人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。", ""]
    else:
        rep += ["无新增。", ""]
    if truncated and not st["bootstrap"]:
        rep += ["> 警告: 单日新增超 %d, 本轮转换 %d 条, 其余留待下轮继续消化; 若长期未排空请检查仓库是否结构性变更。" % (len(all_new), MAX_NEW_TPL), ""]
    new_abs = [str(pathlib.Path(args.nuclei_repo) / t) for t in new_tpls]
    (out_dir / "new_templates.txt").write_text(
        "\n".join(new_abs) + ("\n" if new_abs else ""), encoding="utf-8")

    # ---- 2) CISA KEV (官方发现器) ----
    kev_new, kev_total, kev_err = [], 0, ""
    try:
        kev_new, kev_total = fetch_kev(st)
    except Exception as e:
        kev_err = str(e)[:80]
    rep += ["## 2. CISA KEV 新增: %d 条 (feed 总量 %d)" % (len(kev_new), kev_total), ""]
    if kev_err:
        rep += ["获取失败: `%s` (下轮重试补 diff)" % kev_err, ""]
    if st["bootstrap"] and not kev_err:
        rep += ["首次运行: %d 条存量 KEV 记为基线。" % len(kev_new), ""]
        st["kev"] |= {k["cve"] for k in kev_new}
    elif kev_new:
        rep += ["| CVE | 厂商/产品 | 名称 | 收录日 | nuclei 模板 |", "|---|---|---|---|---|"]
        for k in kev_new:
            rep.append("| [%s](https://nvd.nist.gov/vuln/detail/%s) | %s %s | %s | %s | %s |" % (
                k["cve"], k["cve"], k["vendor"], k["product"], k["name"], k["date"], tpl_col(k["cve"], cve_map)))
        if not st["bootstrap"] and len(kev_new) > 100:
            rep += ["> 警告: 单次 KEV 新增 %d 条异常偏多, 疑似基线缺失或 feed 批量更新, 请人工核对。" % len(kev_new), ""]
        rep += [""]
        st["kev"] |= {k["cve"] for k in kev_new}
    elif not kev_err:
        rep += ["无新增。", ""]

    # ---- 3) NVD 近 N 天高危 (官方发现器) ----
    nvd_items, nvd_err = [], ""
    try:
        nvd_items = fetch_nvd(args.nvd_days)
    except Exception as e:
        nvd_err = str(e)[:80]
    cutoff = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%d")
    st["nvd"] = {k: v for k, v in st["nvd"].items() if v >= cutoff}
    nvd_new = [i for i in nvd_items if i["cve"] not in st["nvd"]]
    for i in nvd_new:
        st["nvd"][i["cve"]] = today
    rep += ["## 3. NVD 近 %d 天新增高危 (CRITICAL/HIGH): %d 条" % (args.nvd_days, len(nvd_new)), ""]
    if nvd_err:
        rep += ["获取失败: `%s`" % nvd_err, ""]
    if nvd_new:
        kev_ids = {k["cve"] for k in kev_new}
        rep += ["| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |", "|---|---|---|---|---|"]
        for i in nvd_new:
            dup = " (与KEV重复)" if i["cve"] in kev_ids else ""
            rep.append("| [%s](https://nvd.nist.gov/vuln/detail/%s) | %s | %s | %s | %s%s |" % (
                i["cve"], i["cve"], i["sev"], i["score"], i["published"], tpl_col(i["cve"], cve_map), dup))
        rep += [""]

    # ---- 4) 无 nuclei 模板高危 CVE 入 PoC/LLM 旁路队列 ----
    bypass_new = enqueue_bypass(st, kev_new, nvd_new, cve_map, today)

    # ---- 行动项汇总 ----
    if not st["bootstrap"]:
        rep += ["## 行动项汇总", ""]
        if new_tpls:
            rep.append("- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`")
        no_tpl = sorted(bypass_new)
        if no_tpl:
            rep.append("- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: %s%s (已入队 %d 条, 旁路产物见 `report/poc/` 与 `report/llm/`)" % (
                ", ".join(no_tpl[:20]), " 等" if len(no_tpl) > 20 else "", len(st["queue"])))
        if not new_tpls and not no_tpl:
            rep.append("- 无 (静默日)")
        rep += ["", "> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。"]

    text = "\n".join(rep) + "\n"
    (out_dir / ("daily_%s.md" % today)).write_text(text, encoding="utf-8")
    (out_dir / "daily_report.md").write_text(text, encoding="utf-8")
    save_state(state_dir, st)
    print("cve_collect 完成: 模式=%s | 新增 diff %d | 转换清单 %d | KEV 新增 %d | NVD 新增高危 %d | 旁路入队 %d (待办 %d)" % (
        "bootstrap" if st["bootstrap"] else "incremental", len(all_new), len(new_tpls), len(kev_new),
        len(nvd_new), len(bypass_new), len(st["queue"])))


if __name__ == "__main__":
    main()
