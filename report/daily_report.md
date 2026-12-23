# 每日 CVE 情报报告 2026-12-23

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 10 条

| 模板 |
|---|
| `http/cves/2025/CVE-2025-14436.yaml` |
| `http/cves/2025/CVE-2025-14736.yaml` |
| `http/cves/2026/CVE-2026-10750.yaml` |
| `http/cves/2026/CVE-2026-128050.yaml` |
| `http/cves/2026/CVE-2026-14849.yaml` |
| `http/cves/2026/CVE-2026-154269.yaml` |
| `http/cves/2026/CVE-2026-157914.yaml` |
| `http/cves/2026/CVE-2026-19251.yaml` |
| `http/cves/2026/CVE-2026-69157.yaml` |
| `http/cves/2026/CVE-2026-97875.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 4 条 (feed 总量 1867)

| CVE | 厂商/产品 | 名称 | 收录日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-156442](https://nvd.nist.gov/vuln/detail/CVE-2026-156442) | Quantum CatDV | Quantum CatDV Server Improper Neutralization of Special Elements used  | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-156441](https://nvd.nist.gov/vuln/detail/CVE-2026-156441) | Quantum CatDV | Quantum CatDV Server Missing Authentication for Critical Function Vuln | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-125615](https://nvd.nist.gov/vuln/detail/CVE-2026-125615) | Six Apart Movable Type | Six Apart Movable Type OS Command Injection Vulnerability | 2026-12-23 | `http/cves/2026/CVE-2026-125615.yaml` 等 3 个 |
| [CVE-2026-144980](https://nvd.nist.gov/vuln/detail/CVE-2026-144980) | Six Apart Movable Type | Six Apart Movable Type Observable Discrepancy Vulnerability | 2026-12-23 | 无 → 待 PoC/LLM |

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 130 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2022-20726](https://nvd.nist.gov/vuln/detail/CVE-2022-20726) | CRITICAL | 5.5 | 2022-04-15 | 无 → 待 PoC/LLM |
| [CVE-2025-58068](https://nvd.nist.gov/vuln/detail/CVE-2025-58068) | CRITICAL | 9.1 | 2025-08-29 | 无 → 待 PoC/LLM |
| [CVE-2026-37171](https://nvd.nist.gov/vuln/detail/CVE-2026-37171) | CRITICAL | 5.9 | 2026-08-07 | 无 → 待 PoC/LLM |
| [CVE-2026-139933](https://nvd.nist.gov/vuln/detail/CVE-2026-139933) | CRITICAL | 9.1 | 2026-12-10 | 无 → 待 PoC/LLM |
| [CVE-2026-158251](https://nvd.nist.gov/vuln/detail/CVE-2026-158251) | CRITICAL | 9.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158271](https://nvd.nist.gov/vuln/detail/CVE-2026-158271) | CRITICAL | 9.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158278](https://nvd.nist.gov/vuln/detail/CVE-2026-158278) | CRITICAL | 9.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158298](https://nvd.nist.gov/vuln/detail/CVE-2026-158298) | CRITICAL | 9.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158339](https://nvd.nist.gov/vuln/detail/CVE-2026-158339) | CRITICAL | 9.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158145](https://nvd.nist.gov/vuln/detail/CVE-2026-158145) | CRITICAL | 9.9 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-144413](https://nvd.nist.gov/vuln/detail/CVE-2026-144413) | CRITICAL | 9.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158533](https://nvd.nist.gov/vuln/detail/CVE-2026-158533) | CRITICAL | 9.9 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158779](https://nvd.nist.gov/vuln/detail/CVE-2026-158779) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158534](https://nvd.nist.gov/vuln/detail/CVE-2026-158534) | CRITICAL | 9.9 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158535](https://nvd.nist.gov/vuln/detail/CVE-2026-158535) | CRITICAL | 10.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158813](https://nvd.nist.gov/vuln/detail/CVE-2026-158813) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158879](https://nvd.nist.gov/vuln/detail/CVE-2026-158879) | CRITICAL | 9.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158897](https://nvd.nist.gov/vuln/detail/CVE-2026-158897) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-125351](https://nvd.nist.gov/vuln/detail/CVE-2026-125351) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-13261](https://nvd.nist.gov/vuln/detail/CVE-2026-13261) | CRITICAL | 9.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158537](https://nvd.nist.gov/vuln/detail/CVE-2026-158537) | CRITICAL | 10.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-16995](https://nvd.nist.gov/vuln/detail/CVE-2026-16995) | CRITICAL | 9.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-17205](https://nvd.nist.gov/vuln/detail/CVE-2026-17205) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158539](https://nvd.nist.gov/vuln/detail/CVE-2026-158539) | CRITICAL | 10.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158540](https://nvd.nist.gov/vuln/detail/CVE-2026-158540) | CRITICAL | 10.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158545](https://nvd.nist.gov/vuln/detail/CVE-2026-158545) | CRITICAL | 9.6 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158987](https://nvd.nist.gov/vuln/detail/CVE-2026-158987) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-155818](https://nvd.nist.gov/vuln/detail/CVE-2026-155818) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-155832](https://nvd.nist.gov/vuln/detail/CVE-2026-155832) | CRITICAL | 9.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-155723](https://nvd.nist.gov/vuln/detail/CVE-2026-155723) | CRITICAL | 9.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2023-33953](https://nvd.nist.gov/vuln/detail/CVE-2023-33953) | HIGH | 7.5 | 2023-08-09 | 无 → 待 PoC/LLM |
| [CVE-2023-4785](https://nvd.nist.gov/vuln/detail/CVE-2023-4785) | HIGH | 7.5 | 2023-09-13 | 无 → 待 PoC/LLM |
| [CVE-2026-32274](https://nvd.nist.gov/vuln/detail/CVE-2026-32274) | HIGH | 7.5 | 2026-03-12 | 无 → 待 PoC/LLM |
| [CVE-2026-55555](https://nvd.nist.gov/vuln/detail/CVE-2026-55555) | HIGH | 7.5 | 2026-07-28 | 无 → 待 PoC/LLM |
| [CVE-2026-125464](https://nvd.nist.gov/vuln/detail/CVE-2026-125464) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-127964](https://nvd.nist.gov/vuln/detail/CVE-2026-127964) | HIGH | 6.7 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-134080](https://nvd.nist.gov/vuln/detail/CVE-2026-134080) | HIGH | 6.8 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-144359](https://nvd.nist.gov/vuln/detail/CVE-2026-144359) | HIGH | 8.2 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-144363](https://nvd.nist.gov/vuln/detail/CVE-2026-144363) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-156000](https://nvd.nist.gov/vuln/detail/CVE-2026-156000) | HIGH | 7.2 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156442](https://nvd.nist.gov/vuln/detail/CVE-2026-156442) | HIGH | 7.7 | 2026-12-21 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-157165](https://nvd.nist.gov/vuln/detail/CVE-2026-157165) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158236](https://nvd.nist.gov/vuln/detail/CVE-2026-158236) | HIGH | 7.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158241](https://nvd.nist.gov/vuln/detail/CVE-2026-158241) | HIGH | 8.1 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158257](https://nvd.nist.gov/vuln/detail/CVE-2026-158257) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158269](https://nvd.nist.gov/vuln/detail/CVE-2026-158269) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158290](https://nvd.nist.gov/vuln/detail/CVE-2026-158290) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158293](https://nvd.nist.gov/vuln/detail/CVE-2026-158293) | HIGH | 7.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158296](https://nvd.nist.gov/vuln/detail/CVE-2026-158296) | HIGH | 7.8 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158299](https://nvd.nist.gov/vuln/detail/CVE-2026-158299) | HIGH | 7.5 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-158329](https://nvd.nist.gov/vuln/detail/CVE-2026-158329) | HIGH | 7.3 | 2026-12-22 | 无 → 待 PoC/LLM |
| [CVE-2026-157167](https://nvd.nist.gov/vuln/detail/CVE-2026-157167) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158336](https://nvd.nist.gov/vuln/detail/CVE-2026-158336) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-157171](https://nvd.nist.gov/vuln/detail/CVE-2026-157171) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-118520](https://nvd.nist.gov/vuln/detail/CVE-2026-118520) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-115511](https://nvd.nist.gov/vuln/detail/CVE-2026-115511) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-149704](https://nvd.nist.gov/vuln/detail/CVE-2026-149704) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-97021](https://nvd.nist.gov/vuln/detail/CVE-2026-97021) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-147727](https://nvd.nist.gov/vuln/detail/CVE-2026-147727) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-149718](https://nvd.nist.gov/vuln/detail/CVE-2026-149718) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158150](https://nvd.nist.gov/vuln/detail/CVE-2026-158150) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158151](https://nvd.nist.gov/vuln/detail/CVE-2026-158151) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158532](https://nvd.nist.gov/vuln/detail/CVE-2026-158532) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158193](https://nvd.nist.gov/vuln/detail/CVE-2026-158193) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158774](https://nvd.nist.gov/vuln/detail/CVE-2026-158774) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158819](https://nvd.nist.gov/vuln/detail/CVE-2026-158819) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158825](https://nvd.nist.gov/vuln/detail/CVE-2026-158825) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158876](https://nvd.nist.gov/vuln/detail/CVE-2026-158876) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158885](https://nvd.nist.gov/vuln/detail/CVE-2026-158885) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158888](https://nvd.nist.gov/vuln/detail/CVE-2026-158888) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158891](https://nvd.nist.gov/vuln/detail/CVE-2026-158891) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158901](https://nvd.nist.gov/vuln/detail/CVE-2026-158901) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-11924](https://nvd.nist.gov/vuln/detail/CVE-2026-11924) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-12096](https://nvd.nist.gov/vuln/detail/CVE-2026-12096) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-12140](https://nvd.nist.gov/vuln/detail/CVE-2026-12140) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-13254](https://nvd.nist.gov/vuln/detail/CVE-2026-13254) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-13255](https://nvd.nist.gov/vuln/detail/CVE-2026-13255) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-13274](https://nvd.nist.gov/vuln/detail/CVE-2026-13274) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-13296](https://nvd.nist.gov/vuln/detail/CVE-2026-13296) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158538](https://nvd.nist.gov/vuln/detail/CVE-2026-158538) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-16698](https://nvd.nist.gov/vuln/detail/CVE-2026-16698) | HIGH | 7.2 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-19497](https://nvd.nist.gov/vuln/detail/CVE-2026-19497) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2025-71506](https://nvd.nist.gov/vuln/detail/CVE-2025-71506) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158196](https://nvd.nist.gov/vuln/detail/CVE-2026-158196) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158543](https://nvd.nist.gov/vuln/detail/CVE-2026-158543) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158933](https://nvd.nist.gov/vuln/detail/CVE-2026-158933) | HIGH | 8.7 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158941](https://nvd.nist.gov/vuln/detail/CVE-2026-158941) | HIGH | 8.2 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158942](https://nvd.nist.gov/vuln/detail/CVE-2026-158942) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158943](https://nvd.nist.gov/vuln/detail/CVE-2026-158943) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158944](https://nvd.nist.gov/vuln/detail/CVE-2026-158944) | HIGH | 8.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158945](https://nvd.nist.gov/vuln/detail/CVE-2026-158945) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158946](https://nvd.nist.gov/vuln/detail/CVE-2026-158946) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158947](https://nvd.nist.gov/vuln/detail/CVE-2026-158947) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158948](https://nvd.nist.gov/vuln/detail/CVE-2026-158948) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158949](https://nvd.nist.gov/vuln/detail/CVE-2026-158949) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158950](https://nvd.nist.gov/vuln/detail/CVE-2026-158950) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158951](https://nvd.nist.gov/vuln/detail/CVE-2026-158951) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158952](https://nvd.nist.gov/vuln/detail/CVE-2026-158952) | HIGH | 7.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158953](https://nvd.nist.gov/vuln/detail/CVE-2026-158953) | HIGH | 7.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158960](https://nvd.nist.gov/vuln/detail/CVE-2026-158960) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158961](https://nvd.nist.gov/vuln/detail/CVE-2026-158961) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158974](https://nvd.nist.gov/vuln/detail/CVE-2026-158974) | HIGH | 7.7 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158641](https://nvd.nist.gov/vuln/detail/CVE-2026-158641) | HIGH | 7.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158983](https://nvd.nist.gov/vuln/detail/CVE-2026-158983) | HIGH | 8.8 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158986](https://nvd.nist.gov/vuln/detail/CVE-2026-158986) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-155945](https://nvd.nist.gov/vuln/detail/CVE-2026-155945) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158552](https://nvd.nist.gov/vuln/detail/CVE-2026-158552) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158553](https://nvd.nist.gov/vuln/detail/CVE-2026-158553) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158554](https://nvd.nist.gov/vuln/detail/CVE-2026-158554) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-81752](https://nvd.nist.gov/vuln/detail/CVE-2026-81752) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-128880](https://nvd.nist.gov/vuln/detail/CVE-2026-128880) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-128882](https://nvd.nist.gov/vuln/detail/CVE-2026-128882) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-130558](https://nvd.nist.gov/vuln/detail/CVE-2026-130558) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-130559](https://nvd.nist.gov/vuln/detail/CVE-2026-130559) | HIGH | 7.2 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-130568](https://nvd.nist.gov/vuln/detail/CVE-2026-130568) | HIGH | 7.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-130570](https://nvd.nist.gov/vuln/detail/CVE-2026-130570) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-133123](https://nvd.nist.gov/vuln/detail/CVE-2026-133123) | HIGH | 8.2 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-154976](https://nvd.nist.gov/vuln/detail/CVE-2026-154976) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-155829](https://nvd.nist.gov/vuln/detail/CVE-2026-155829) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158560](https://nvd.nist.gov/vuln/detail/CVE-2026-158560) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-17127](https://nvd.nist.gov/vuln/detail/CVE-2026-17127) | HIGH | 8.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-6054](https://nvd.nist.gov/vuln/detail/CVE-2026-6054) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-107344](https://nvd.nist.gov/vuln/detail/CVE-2026-107344) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-118361](https://nvd.nist.gov/vuln/detail/CVE-2026-118361) | HIGH | 8.0 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-127068](https://nvd.nist.gov/vuln/detail/CVE-2026-127068) | HIGH | 8.5 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-128883](https://nvd.nist.gov/vuln/detail/CVE-2026-128883) | HIGH | 8.1 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-130564](https://nvd.nist.gov/vuln/detail/CVE-2026-130564) | HIGH | 7.4 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-155833](https://nvd.nist.gov/vuln/detail/CVE-2026-155833) | HIGH | 7.2 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2026-158636](https://nvd.nist.gov/vuln/detail/CVE-2026-158636) | HIGH | 7.3 | 2026-12-23 | 无 → 待 PoC/LLM |
| [CVE-2025-13517](https://nvd.nist.gov/vuln/detail/CVE-2025-13517) | HIGH | 7.5 | 2026-12-23 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2022-20726, CVE-2023-33953, CVE-2023-4785, CVE-2025-13517, CVE-2025-58068, CVE-2025-71506, CVE-2026-107344, CVE-2026-115511, CVE-2026-118361, CVE-2026-118520, CVE-2026-11924, CVE-2026-12096, CVE-2026-12140, CVE-2026-125351, CVE-2026-125464, CVE-2026-127068, CVE-2026-127964, CVE-2026-128880, CVE-2026-128882, CVE-2026-128883 等 (已入队 100 条, 旁路产物见 `report/poc/` 与 `report/llm/`)

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
