#!/usr/bin/env python3
"""cve_collect / nuclei2combo 流水线回归测试 (mock 上游, 无网络)

覆盖审查修复:
- F1 基线模式不产出转换清单 (new_templates.txt 为空, xargs -r 自动跳过)
- F2 增量截断的剩余模板下轮继续消化, 不永久丢失
- F3 NVD 按 totalResults 分页拉全
- F4 (nuclei2combo) raw 请求行 {{BaseURL}} 前导空格已剥除, 不产生死规则
- F5 state 文件损坏自动降级基线重建 (自愈)
- F7 KEV feed 结构异常显式报错 (不静默当 0 新增)

用法: python3 test/test_cve_collect.py  (退出码非 0 = 存在失败)
"""
import io, json, pathlib, sys, tempfile
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import cve_collect as cc  # noqa: E402
import nuclei2combo as nc  # noqa: E402

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print("PASS", name)
        passed += 1
    else:
        print("FAIL", name, detail)
        failed += 1


def run_collect(repo, state, out):
    sys.argv = ["cve_collect.py", "--nuclei-repo", str(repo), "--state", str(state), "--out", str(out)]
    buf = io.StringIO()
    with redirect_stdout(buf):
        cc.main()
    return buf.getvalue()


real_sleep = cc.time.sleep
cc.time.sleep = lambda s: None  # 测试不等待限速间隔

# ---- mock 上游: KEV 3 条恒定; NVD 每级 3 条按 resultsPerPage=2 分两页 ----
KEV_FEED = {"vulnerabilities": [
    {"cveID": "CVE-2026-000%d" % k, "vendorProject": "V", "product": "P",
     "vulnerabilityName": "n%d" % k, "dateAdded": "2026-12-01"} for k in (1, 2, 3)]}


def fake_http_json(url, timeout=60):
    if "cisa.gov" in url:
        return KEV_FEED
    from urllib.parse import parse_qs, urlparse
    qs = parse_qs(urlparse(url).query)
    if qs["cvssV3Severity"][0] != "CRITICAL":  # mock 只造 CRITICAL 数据, HIGH 为空
        return {"totalResults": 0, "vulnerabilities": []}
    start = int(qs["startIndex"][0])
    per = int(qs["resultsPerPage"][0])
    rows = [{"cve": {"id": "CVE-2026-100%d" % (start + k), "published": "2026-12-10T00:00:00.000",
                     "descriptions": [{"lang": "en", "value": "d%d" % (start + k)}],
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}
            for k in range(min(per, max(0, 3 - start)))]
    return {"totalResults": 3, "vulnerabilities": rows}


cc.http_json = fake_http_json

TPL = ("id: cve-test-{n}\ninfo:\n  name: t{n}\n  severity: high\n"
       "http:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}/api/t{n}?q=1' and '1'='1\"\n")

tmp = pathlib.Path(tempfile.mkdtemp())
repo = tmp / "nuclei-templates"
d = repo / "http" / "cves" / "2026"
d.mkdir(parents=True)
state, out = tmp / "state", tmp / "out"
for n in range(1, 6):  # 存量 T1..T5
    (d / ("T%d.yaml" % n)).write_text(TPL.format(n=n))

# ---- F1: 基线模式 → 转换清单为空 + 全量记基线 + 报告标注基线 ----
run_collect(repo, state, out)
check("F1 bootstrap 转换清单为空", (out / "new_templates.txt").read_text() == "")
check("F1 基线 state 记录 5 个", len((state / "seen_nuclei.txt").read_text().splitlines()) == 5)
rep1 = (out / "daily_report.md").read_text()
check("F1 报告标注基线模式", "基线建立" in rep1)
check("F1 报告 KEV 基线不倾倒", "3 条存量 KEV 记为基线" in rep1 and "## 行动项汇总" not in rep1)

# ---- F2: 一次性新增 201 个 → 截断 200, 剩 1 个下轮补上 ----
for n in range(6, 207):
    (d / ("T%d.yaml" % n)).write_text(TPL.format(n=n))
run_collect(repo, state, out)
first_round = [l for l in (out / "new_templates.txt").read_text().splitlines() if l.strip()]
check("F2 首轮截断为 200", len(first_round) == 200, "got %d" % len(first_round))
rep2 = (out / "daily_report.md").read_text()
check("F2 报告含截断留待下轮警告", "留待下轮继续消化" in rep2)
run_collect(repo, state, out)
second_round = [l for l in (out / "new_templates.txt").read_text().splitlines() if l.strip()]
# 剩余项按字典序排最后 (本例为 T99); 只要恰好 1 个、文件存在且首轮未处理过即验证 carry-over
first_names = {pathlib.Path(l).name for l in first_round}
check("F2 剩余 1 个下轮补上", len(second_round) == 1
      and pathlib.Path(second_round[0]).exists()
      and pathlib.Path(second_round[0]).name not in first_names,
      repr(second_round))
run_collect(repo, state, out)  # 排空后
check("F2 排空后清单为空", (out / "new_templates.txt").read_text() == "")

# ---- F3: NVD 分页拉全 (2 页 × 2 = 3 条) ----
nvd_items = cc.fetch_nvd(2)
check("F3 NVD 分页拉全", sorted(i["cve"] for i in nvd_items) ==
      ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"],
      repr(sorted(i["cve"] for i in nvd_items)))
check("F3 NVD 分数已解析", all(i["score"] == 9.8 for i in nvd_items))

# ---- F7: KEV 结构异常显式报错 ----
cc.http_json = lambda url, timeout=60: {"unexpected": 1}
try:
    cc.fetch_kev({"kev": set()})
    check("F7 KEV 结构异常报错", False, "未抛出 ValueError")
except ValueError:
    check("F7 KEV 结构异常报错", True)
cc.http_json = fake_http_json

# ---- F5: state 损坏 → 降级基线重建 (自愈, 不炸整轮) ----
(state / "kev_cves.json").write_text("{broken json!!")
run_collect(repo, state, out)
check("F5 坏 state 降级基线 (清单为空)", (out / "new_templates.txt").read_text() == "")
check("F5 坏 state 自愈重建 KEV 基线", json.loads((state / "kev_cves.json").read_text()) ==
      ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])

# ---- F4: nuclei2combo raw 请求行 {{BaseURL}} 前导空格 ----
tpl = {"id": "cve-x", "info": {"name": "raw test", "severity": "high"},
       "http": [{"raw": ["GET {{BaseURL}}/api/login?u=updatexml(1,1,1) HTTP/1.1\nHost: {{Hostname}}"]}]}
status, rule, note, tests = nc.convert(tpl)
uri_vals = [c.get("value") for c in rule["if"]
            if isinstance(c, dict) and c.get("cond") == "uri" and c.get("op") == "contains"]
check("F4 raw 前导空格已剥", uri_vals == ["/api/login"], repr(uri_vals))
check("F4 死规则不再误标 HIGH", status == "HIGH" and rule["action"] == "BLOCK")

cc.time.sleep = real_sleep
print("----")
print("pass=%d fail=%d" % (passed, failed))
sys.exit(1 if failed else 0)
