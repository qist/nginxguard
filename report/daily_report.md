# 每日 CVE 情报报告 2026-12-22

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 8 条

| 模板 |
|---|
| `http/cves/2024/CVE-2024-28752.yaml` |
| `http/cves/2026/CVE-2026-0920.yaml` |
| `http/cves/2026/CVE-2026-100382.yaml` |
| `http/cves/2026/CVE-2026-101767.yaml` |
| `http/cves/2026/CVE-2026-115972.yaml` |
| `http/cves/2026/CVE-2026-120701.yaml` |
| `http/cves/2026/CVE-2026-120706.yaml` |
| `http/cves/2026/CVE-2026-156569.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 2 条 (feed 总量 1863)

| CVE | 厂商/产品 | 名称 | 收录日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-138442](https://nvd.nist.gov/vuln/detail/CVE-2026-138442) | ServiceNow ServiceNow AI Platform | ServiceNow AI Platform Unsafe Reflection Vulnerability | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-145459](https://nvd.nist.gov/vuln/detail/CVE-2026-145459) | Apple iOS and iPadOS | Apple iOS and iPadOS SQL Injection Vulnerability | 2026-12-22 | 无 → 待 PoC/LLM |

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 81 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2022-2825](https://nvd.nist.gov/vuln/detail/CVE-2022-2825) | CRITICAL | 9.8 | 2023-03-29 | 无 → 待 PoC/LLM |
| [CVE-2023-22651](https://nvd.nist.gov/vuln/detail/CVE-2023-22651) | CRITICAL | 9.9 | 2023-05-04 | 无 → 待 PoC/LLM |
| [CVE-2026-133557](https://nvd.nist.gov/vuln/detail/CVE-2026-133557) | CRITICAL | 9.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-133569](https://nvd.nist.gov/vuln/detail/CVE-2026-133569) | CRITICAL | 9.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-148704](https://nvd.nist.gov/vuln/detail/CVE-2026-148704) | CRITICAL | 9.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-138442](https://nvd.nist.gov/vuln/detail/CVE-2026-138442) | CRITICAL | 10.0 | 2026-12-17 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-156583](https://nvd.nist.gov/vuln/detail/CVE-2026-156583) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156587](https://nvd.nist.gov/vuln/detail/CVE-2026-156587) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156589](https://nvd.nist.gov/vuln/detail/CVE-2026-156589) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156591](https://nvd.nist.gov/vuln/detail/CVE-2026-156591) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156833](https://nvd.nist.gov/vuln/detail/CVE-2026-156833) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2021-48010](https://nvd.nist.gov/vuln/detail/CVE-2021-48010) | CRITICAL | 9.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156339](https://nvd.nist.gov/vuln/detail/CVE-2026-156339) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156354](https://nvd.nist.gov/vuln/detail/CVE-2026-156354) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156254](https://nvd.nist.gov/vuln/detail/CVE-2026-156254) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156901](https://nvd.nist.gov/vuln/detail/CVE-2026-156901) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157866](https://nvd.nist.gov/vuln/detail/CVE-2026-157866) | CRITICAL | 9.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156546](https://nvd.nist.gov/vuln/detail/CVE-2026-156546) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156911](https://nvd.nist.gov/vuln/detail/CVE-2026-156911) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157914](https://nvd.nist.gov/vuln/detail/CVE-2026-157914) | CRITICAL | 9.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157933](https://nvd.nist.gov/vuln/detail/CVE-2026-157933) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-119015](https://nvd.nist.gov/vuln/detail/CVE-2026-119015) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-119016](https://nvd.nist.gov/vuln/detail/CVE-2026-119016) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156255](https://nvd.nist.gov/vuln/detail/CVE-2026-156255) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156337](https://nvd.nist.gov/vuln/detail/CVE-2026-156337) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156340](https://nvd.nist.gov/vuln/detail/CVE-2026-156340) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157089](https://nvd.nist.gov/vuln/detail/CVE-2026-157089) | CRITICAL | 10.0 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158189](https://nvd.nist.gov/vuln/detail/CVE-2026-158189) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158192](https://nvd.nist.gov/vuln/detail/CVE-2026-158192) | CRITICAL | 9.9 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2019-0875](https://nvd.nist.gov/vuln/detail/CVE-2019-0875) | HIGH | 7.5 | 2019-04-09 | 无 → 待 PoC/LLM |
| [CVE-2022-33246](https://nvd.nist.gov/vuln/detail/CVE-2022-33246) | HIGH | 6.7 | 2023-02-12 | 无 → 待 PoC/LLM |
| [CVE-2022-28685](https://nvd.nist.gov/vuln/detail/CVE-2022-28685) | HIGH | 7.8 | 2023-03-29 | 无 → 待 PoC/LLM |
| [CVE-2023-25619](https://nvd.nist.gov/vuln/detail/CVE-2023-25619) | HIGH | 7.5 | 2023-04-19 | 无 → 待 PoC/LLM |
| [CVE-2021-23166](https://nvd.nist.gov/vuln/detail/CVE-2021-23166) | HIGH | 8.7 | 2023-04-25 | 无 → 待 PoC/LLM |
| [CVE-2024-6387](https://nvd.nist.gov/vuln/detail/CVE-2024-6387) | HIGH | 8.1 | 2024-07-01 | 无 → 待 PoC/LLM |
| [CVE-2024-40883](https://nvd.nist.gov/vuln/detail/CVE-2024-40883) | HIGH | 8.8 | 2024-08-01 | 无 → 待 PoC/LLM |
| [CVE-2026-100204](https://nvd.nist.gov/vuln/detail/CVE-2026-100204) | HIGH | 7.0 | 2026-11-10 | 无 → 待 PoC/LLM |
| [CVE-2026-102224](https://nvd.nist.gov/vuln/detail/CVE-2026-102224) | HIGH | 8.4 | 2026-11-10 | 无 → 待 PoC/LLM |
| [CVE-2026-120006](https://nvd.nist.gov/vuln/detail/CVE-2026-120006) | HIGH | 7.5 | 2026-11-10 | 无 → 待 PoC/LLM |
| [CVE-2026-120778](https://nvd.nist.gov/vuln/detail/CVE-2026-120778) | HIGH | 7.3 | 2026-11-10 | 无 → 待 PoC/LLM |
| [CVE-2026-125595](https://nvd.nist.gov/vuln/detail/CVE-2026-125595) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-125605](https://nvd.nist.gov/vuln/detail/CVE-2026-125605) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-127973](https://nvd.nist.gov/vuln/detail/CVE-2026-127973) | HIGH | 5.9 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-127980](https://nvd.nist.gov/vuln/detail/CVE-2026-127980) | HIGH | 7.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-134090](https://nvd.nist.gov/vuln/detail/CVE-2026-134090) | HIGH | 6.6 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-148703](https://nvd.nist.gov/vuln/detail/CVE-2026-148703) | HIGH | 8.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-148705](https://nvd.nist.gov/vuln/detail/CVE-2026-148705) | HIGH | 8.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-148706](https://nvd.nist.gov/vuln/detail/CVE-2026-148706) | HIGH | 8.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-148707](https://nvd.nist.gov/vuln/detail/CVE-2026-148707) | HIGH | 8.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-148708](https://nvd.nist.gov/vuln/detail/CVE-2026-148708) | HIGH | 8.1 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-156585](https://nvd.nist.gov/vuln/detail/CVE-2026-156585) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156598](https://nvd.nist.gov/vuln/detail/CVE-2026-156598) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156604](https://nvd.nist.gov/vuln/detail/CVE-2026-156604) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156839](https://nvd.nist.gov/vuln/detail/CVE-2026-156839) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156841](https://nvd.nist.gov/vuln/detail/CVE-2026-156841) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156257](https://nvd.nist.gov/vuln/detail/CVE-2026-156257) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156336](https://nvd.nist.gov/vuln/detail/CVE-2026-156336) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156342](https://nvd.nist.gov/vuln/detail/CVE-2026-156342) | HIGH | 8.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156907](https://nvd.nist.gov/vuln/detail/CVE-2026-156907) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157867](https://nvd.nist.gov/vuln/detail/CVE-2026-157867) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2020-37294](https://nvd.nist.gov/vuln/detail/CVE-2020-37294) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157907](https://nvd.nist.gov/vuln/detail/CVE-2026-157907) | HIGH | 8.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157911](https://nvd.nist.gov/vuln/detail/CVE-2026-157911) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157917](https://nvd.nist.gov/vuln/detail/CVE-2026-157917) | HIGH | 8.2 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-155820](https://nvd.nist.gov/vuln/detail/CVE-2026-155820) | HIGH | 8.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156913](https://nvd.nist.gov/vuln/detail/CVE-2026-156913) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156914](https://nvd.nist.gov/vuln/detail/CVE-2026-156914) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-7369](https://nvd.nist.gov/vuln/detail/CVE-2026-7369) | HIGH | 8.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-132867](https://nvd.nist.gov/vuln/detail/CVE-2026-132867) | HIGH | 7.7 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-156272](https://nvd.nist.gov/vuln/detail/CVE-2026-156272) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157079](https://nvd.nist.gov/vuln/detail/CVE-2026-157079) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-71358](https://nvd.nist.gov/vuln/detail/CVE-2026-71358) | HIGH | 8.6 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157088](https://nvd.nist.gov/vuln/detail/CVE-2026-157088) | HIGH | 8.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-77208](https://nvd.nist.gov/vuln/detail/CVE-2026-77208) | HIGH | 8.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-77209](https://nvd.nist.gov/vuln/detail/CVE-2026-77209) | HIGH | 8.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-77229](https://nvd.nist.gov/vuln/detail/CVE-2026-77229) | HIGH | 8.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-77231](https://nvd.nist.gov/vuln/detail/CVE-2026-77231) | HIGH | 7.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157092](https://nvd.nist.gov/vuln/detail/CVE-2026-157092) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157109](https://nvd.nist.gov/vuln/detail/CVE-2026-157109) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-155827](https://nvd.nist.gov/vuln/detail/CVE-2026-155827) | HIGH | 7.2 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157110](https://nvd.nist.gov/vuln/detail/CVE-2026-157110) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2019-0875, CVE-2020-37294, CVE-2021-23166, CVE-2021-48010, CVE-2022-2825, CVE-2022-28685, CVE-2022-33246, CVE-2023-22651, CVE-2023-25619, CVE-2024-40883, CVE-2024-6387, CVE-2026-100204, CVE-2026-102224, CVE-2026-119015, CVE-2026-119016, CVE-2026-120006, CVE-2026-120778, CVE-2026-125595, CVE-2026-125605, CVE-2026-127973 等 (已入队 82 条, 旁路产物见 `report/poc/` 与 `report/llm/`)

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
