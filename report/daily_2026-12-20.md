# 每日 CVE 情报报告 2026-12-20

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 1 条

| 模板 |
|---|
| `http/cves/2026/CVE-2026-22765.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 0 条 (feed 总量 1861)

无新增。

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 14 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-108370](https://nvd.nist.gov/vuln/detail/CVE-2026-108370) | CRITICAL | 9.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-127465](https://nvd.nist.gov/vuln/detail/CVE-2026-127465) | CRITICAL | 9.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-102575](https://nvd.nist.gov/vuln/detail/CVE-2026-102575) | HIGH | 8.7 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-105462](https://nvd.nist.gov/vuln/detail/CVE-2026-105462) | HIGH | 7.2 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-107374](https://nvd.nist.gov/vuln/detail/CVE-2026-107374) | HIGH | 8.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-108369](https://nvd.nist.gov/vuln/detail/CVE-2026-108369) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-118130](https://nvd.nist.gov/vuln/detail/CVE-2026-118130) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-125928](https://nvd.nist.gov/vuln/detail/CVE-2026-125928) | HIGH | 7.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-125929](https://nvd.nist.gov/vuln/detail/CVE-2026-125929) | HIGH | 7.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-125930](https://nvd.nist.gov/vuln/detail/CVE-2026-125930) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-125931](https://nvd.nist.gov/vuln/detail/CVE-2026-125931) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-125962](https://nvd.nist.gov/vuln/detail/CVE-2026-125962) | HIGH | 7.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-127503](https://nvd.nist.gov/vuln/detail/CVE-2026-127503) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-127586](https://nvd.nist.gov/vuln/detail/CVE-2026-127586) | HIGH | 8.8 | 2026-12-20 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2026-102575, CVE-2026-105462, CVE-2026-107374, CVE-2026-108369, CVE-2026-108370, CVE-2026-118130, CVE-2026-125928, CVE-2026-125929, CVE-2026-125930, CVE-2026-125931, CVE-2026-125962, CVE-2026-127465, CVE-2026-127503, CVE-2026-127586 (已入队 14 条, 旁路产物见 `report/poc/` 与 `report/llm/`)

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
