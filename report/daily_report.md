# 每日 CVE 情报报告 2026-12-25

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 5 条

| 模板 |
|---|
| `http/cves/2026/CVE-2026-119155.yaml` |
| `http/cves/2026/CVE-2026-44573.yaml` |
| `http/cves/2026/CVE-2026-64854.yaml` |
| `http/cves/2026/CVE-2026-94599.yaml` |
| `http/cves/2026/CVE-2026-95858.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 0 条 (feed 总量 1867)

无新增。

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 40 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-159629](https://nvd.nist.gov/vuln/detail/CVE-2026-159629) | CRITICAL | 9.1 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159640](https://nvd.nist.gov/vuln/detail/CVE-2026-159640) | CRITICAL | 9.9 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159341](https://nvd.nist.gov/vuln/detail/CVE-2026-159341) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159342](https://nvd.nist.gov/vuln/detail/CVE-2026-159342) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159345](https://nvd.nist.gov/vuln/detail/CVE-2026-159345) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159624](https://nvd.nist.gov/vuln/detail/CVE-2026-159624) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159625](https://nvd.nist.gov/vuln/detail/CVE-2026-159625) | HIGH | 8.2 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159626](https://nvd.nist.gov/vuln/detail/CVE-2026-159626) | HIGH | 8.2 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159630](https://nvd.nist.gov/vuln/detail/CVE-2026-159630) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159631](https://nvd.nist.gov/vuln/detail/CVE-2026-159631) | HIGH | 7.8 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159632](https://nvd.nist.gov/vuln/detail/CVE-2026-159632) | HIGH | 7.4 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159635](https://nvd.nist.gov/vuln/detail/CVE-2026-159635) | HIGH | 8.8 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159645](https://nvd.nist.gov/vuln/detail/CVE-2026-159645) | HIGH | 8.0 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159646](https://nvd.nist.gov/vuln/detail/CVE-2026-159646) | HIGH | 7.1 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159689](https://nvd.nist.gov/vuln/detail/CVE-2026-159689) | HIGH | 7.1 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159691](https://nvd.nist.gov/vuln/detail/CVE-2026-159691) | HIGH | 8.1 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159350](https://nvd.nist.gov/vuln/detail/CVE-2026-159350) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159353](https://nvd.nist.gov/vuln/detail/CVE-2026-159353) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159358](https://nvd.nist.gov/vuln/detail/CVE-2026-159358) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159359](https://nvd.nist.gov/vuln/detail/CVE-2026-159359) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159363](https://nvd.nist.gov/vuln/detail/CVE-2026-159363) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159364](https://nvd.nist.gov/vuln/detail/CVE-2026-159364) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159543](https://nvd.nist.gov/vuln/detail/CVE-2026-159543) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159545](https://nvd.nist.gov/vuln/detail/CVE-2026-159545) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159657](https://nvd.nist.gov/vuln/detail/CVE-2026-159657) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2022-51037](https://nvd.nist.gov/vuln/detail/CVE-2022-51037) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2023-54429](https://nvd.nist.gov/vuln/detail/CVE-2023-54429) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159660](https://nvd.nist.gov/vuln/detail/CVE-2026-159660) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159661](https://nvd.nist.gov/vuln/detail/CVE-2026-159661) | HIGH | 7.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159697](https://nvd.nist.gov/vuln/detail/CVE-2026-159697) | HIGH | 8.8 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159698](https://nvd.nist.gov/vuln/detail/CVE-2026-159698) | HIGH | 7.5 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159700](https://nvd.nist.gov/vuln/detail/CVE-2026-159700) | HIGH | 8.7 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159701](https://nvd.nist.gov/vuln/detail/CVE-2026-159701) | HIGH | 8.1 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-159702](https://nvd.nist.gov/vuln/detail/CVE-2026-159702) | HIGH | 8.8 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-160020](https://nvd.nist.gov/vuln/detail/CVE-2026-160020) | HIGH | 8.2 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-160021](https://nvd.nist.gov/vuln/detail/CVE-2026-160021) | HIGH | 8.3 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-160022](https://nvd.nist.gov/vuln/detail/CVE-2026-160022) | HIGH | 7.6 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-160023](https://nvd.nist.gov/vuln/detail/CVE-2026-160023) | HIGH | 8.8 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-160024](https://nvd.nist.gov/vuln/detail/CVE-2026-160024) | HIGH | 8.8 | 2026-12-25 | 无 → 待 PoC/LLM |
| [CVE-2026-160025](https://nvd.nist.gov/vuln/detail/CVE-2026-160025) | HIGH | 8.8 | 2026-12-25 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2022-51037, CVE-2023-54429, CVE-2026-159341, CVE-2026-159342, CVE-2026-159345, CVE-2026-159350, CVE-2026-159353, CVE-2026-159358, CVE-2026-159359, CVE-2026-159363, CVE-2026-159364, CVE-2026-159543, CVE-2026-159545, CVE-2026-159624, CVE-2026-159625, CVE-2026-159626, CVE-2026-159629, CVE-2026-159630, CVE-2026-159631, CVE-2026-159632 等 (已入队 40 条, 旁路产物见 `report/poc/` 与 `report/llm/`)

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
