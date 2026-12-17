# 每日 CVE 情报报告 2026-12-17

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 3 条

| 模板 |
|---|
| `http/cves/2021/CVE-2021-45788.yaml` |
| `http/cves/2026/CVE-2026-137189.yaml` |
| `http/cves/2026/CVE-2026-145179.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 3 条 (feed 总量 1853)

| CVE | 厂商/产品 | 名称 | 收录日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-151754](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) | Barracuda Networks Email Security Gateway (ESG) | Barracuda Email Security Gateway OS Command Injection Vulnerability | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154269](https://nvd.nist.gov/vuln/detail/CVE-2026-154269) | Drupal Core | Drupal Core Missing Authorization Vulnerability | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-133146](https://nvd.nist.gov/vuln/detail/CVE-2026-133146) | Ping Identity PingAM | Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerabilit | 2026-12-17 | 无 → 待 PoC/LLM |

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 69 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2018-0151](https://nvd.nist.gov/vuln/detail/CVE-2018-0151) | CRITICAL | 9.8 | 2018-03-28 | 无 → 待 PoC/LLM |
| [CVE-2022-44371](https://nvd.nist.gov/vuln/detail/CVE-2022-44371) | CRITICAL | 9.8 | 2022-12-07 | 无 → 待 PoC/LLM |
| [CVE-2023-4674](https://nvd.nist.gov/vuln/detail/CVE-2023-4674) | CRITICAL | 9.8 | 2023-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-80325](https://nvd.nist.gov/vuln/detail/CVE-2026-80325) | CRITICAL | 9.9 | 2026-12-02 | `http/cves/2026/CVE-2026-80325.yaml` 等 3 个 |
| [CVE-2026-146634](https://nvd.nist.gov/vuln/detail/CVE-2026-146634) | CRITICAL | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-146635](https://nvd.nist.gov/vuln/detail/CVE-2026-146635) | CRITICAL | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-146636](https://nvd.nist.gov/vuln/detail/CVE-2026-146636) | CRITICAL | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-125554](https://nvd.nist.gov/vuln/detail/CVE-2026-125554) | CRITICAL | 8.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133381](https://nvd.nist.gov/vuln/detail/CVE-2026-133381) | CRITICAL | 8.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133382](https://nvd.nist.gov/vuln/detail/CVE-2026-133382) | CRITICAL | 8.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133383](https://nvd.nist.gov/vuln/detail/CVE-2026-133383) | CRITICAL | 8.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133386](https://nvd.nist.gov/vuln/detail/CVE-2026-133386) | CRITICAL | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-151754](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) | CRITICAL | 9.8 | 2026-12-16 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-154142](https://nvd.nist.gov/vuln/detail/CVE-2026-154142) | CRITICAL | 9.9 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154719](https://nvd.nist.gov/vuln/detail/CVE-2026-154719) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154822](https://nvd.nist.gov/vuln/detail/CVE-2026-154822) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154827](https://nvd.nist.gov/vuln/detail/CVE-2026-154827) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154860](https://nvd.nist.gov/vuln/detail/CVE-2026-154860) | CRITICAL | 10.0 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2022-51036](https://nvd.nist.gov/vuln/detail/CVE-2022-51036) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-137380](https://nvd.nist.gov/vuln/detail/CVE-2026-137380) | CRITICAL | 9.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-80326](https://nvd.nist.gov/vuln/detail/CVE-2026-80326) | HIGH | 8.8 | 2026-12-02 | 无 → 待 PoC/LLM |
| [CVE-2026-146633](https://nvd.nist.gov/vuln/detail/CVE-2026-146633) | HIGH | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-125534](https://nvd.nist.gov/vuln/detail/CVE-2026-125534) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-125541](https://nvd.nist.gov/vuln/detail/CVE-2026-125541) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-125550](https://nvd.nist.gov/vuln/detail/CVE-2026-125550) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133283](https://nvd.nist.gov/vuln/detail/CVE-2026-133283) | HIGH | 5.9 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133372](https://nvd.nist.gov/vuln/detail/CVE-2026-133372) | HIGH | 6.6 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-144378](https://nvd.nist.gov/vuln/detail/CVE-2026-144378) | HIGH | 7.3 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145332](https://nvd.nist.gov/vuln/detail/CVE-2026-145332) | HIGH | 6.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145335](https://nvd.nist.gov/vuln/detail/CVE-2026-145335) | HIGH | 8.8 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145698](https://nvd.nist.gov/vuln/detail/CVE-2026-145698) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-151770](https://nvd.nist.gov/vuln/detail/CVE-2026-151770) | HIGH | 8.8 | 2026-12-14 | 无 → 待 PoC/LLM |
| [CVE-2023-54428](https://nvd.nist.gov/vuln/detail/CVE-2023-54428) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2025-71490](https://nvd.nist.gov/vuln/detail/CVE-2025-71490) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2025-71496](https://nvd.nist.gov/vuln/detail/CVE-2025-71496) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2025-71499](https://nvd.nist.gov/vuln/detail/CVE-2025-71499) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2025-71500](https://nvd.nist.gov/vuln/detail/CVE-2025-71500) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-124075](https://nvd.nist.gov/vuln/detail/CVE-2026-124075) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-127014](https://nvd.nist.gov/vuln/detail/CVE-2026-127014) | HIGH | 8.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-131860](https://nvd.nist.gov/vuln/detail/CVE-2026-131860) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-132205](https://nvd.nist.gov/vuln/detail/CVE-2026-132205) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-141422](https://nvd.nist.gov/vuln/detail/CVE-2026-141422) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-142166](https://nvd.nist.gov/vuln/detail/CVE-2026-142166) | HIGH | 8.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-145198](https://nvd.nist.gov/vuln/detail/CVE-2026-145198) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-151956](https://nvd.nist.gov/vuln/detail/CVE-2026-151956) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154144](https://nvd.nist.gov/vuln/detail/CVE-2026-154144) | HIGH | 7.0 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154620](https://nvd.nist.gov/vuln/detail/CVE-2026-154620) | HIGH | 7.3 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154723](https://nvd.nist.gov/vuln/detail/CVE-2026-154723) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154832](https://nvd.nist.gov/vuln/detail/CVE-2026-154832) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154861](https://nvd.nist.gov/vuln/detail/CVE-2026-154861) | HIGH | 7.3 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155021](https://nvd.nist.gov/vuln/detail/CVE-2026-155021) | HIGH | 8.3 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-127175](https://nvd.nist.gov/vuln/detail/CVE-2026-127175) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2021-48030](https://nvd.nist.gov/vuln/detail/CVE-2021-48030) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-128873](https://nvd.nist.gov/vuln/detail/CVE-2026-128873) | HIGH | 8.3 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-132164](https://nvd.nist.gov/vuln/detail/CVE-2026-132164) | HIGH | 8.6 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-132171](https://nvd.nist.gov/vuln/detail/CVE-2026-132171) | HIGH | 8.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-132193](https://nvd.nist.gov/vuln/detail/CVE-2026-132193) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-135900](https://nvd.nist.gov/vuln/detail/CVE-2026-135900) | HIGH | 7.4 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-136239](https://nvd.nist.gov/vuln/detail/CVE-2026-136239) | HIGH | 8.3 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-136646](https://nvd.nist.gov/vuln/detail/CVE-2026-136646) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-136664](https://nvd.nist.gov/vuln/detail/CVE-2026-136664) | HIGH | 8.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155156](https://nvd.nist.gov/vuln/detail/CVE-2026-155156) | HIGH | 7.0 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155165](https://nvd.nist.gov/vuln/detail/CVE-2026-155165) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155170](https://nvd.nist.gov/vuln/detail/CVE-2026-155170) | HIGH | 8.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-119538](https://nvd.nist.gov/vuln/detail/CVE-2026-119538) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-123143](https://nvd.nist.gov/vuln/detail/CVE-2026-123143) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-136658](https://nvd.nist.gov/vuln/detail/CVE-2026-136658) | HIGH | 7.7 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-150239](https://nvd.nist.gov/vuln/detail/CVE-2026-150239) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-82831](https://nvd.nist.gov/vuln/detail/CVE-2026-82831) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2018-0151, CVE-2021-48030, CVE-2022-44371, CVE-2022-51036, CVE-2023-4674, CVE-2023-54428, CVE-2025-71490, CVE-2025-71496, CVE-2025-71499, CVE-2025-71500, CVE-2026-119538, CVE-2026-123143, CVE-2026-124075, CVE-2026-125534, CVE-2026-125541, CVE-2026-125550, CVE-2026-125554, CVE-2026-127014, CVE-2026-127175, CVE-2026-128873

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
