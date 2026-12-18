# 每日 CVE 情报报告 2026-12-18

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 14 条

| 模板 |
|---|
| `http/cves/2017/CVE-2017-16651.yaml` |
| `http/cves/2019/CVE-2019-1003005.yaml` |
| `http/cves/2021/CVE-2021-24908.yaml` |
| `http/cves/2021/CVE-2021-45788.yaml` |
| `http/cves/2022/CVE-2022-1547.yaml` |
| `http/cves/2023/CVE-2023-54357.yaml` |
| `http/cves/2025/CVE-2025-13780.yaml` |
| `http/cves/2026/CVE-2026-112363.yaml` |
| `http/cves/2026/CVE-2026-116165.yaml` |
| `http/cves/2026/CVE-2026-118421.yaml` |
| `http/cves/2026/CVE-2026-137189.yaml` |
| `http/cves/2026/CVE-2026-145179.yaml` |
| `http/cves/2026/CVE-2026-61689.yaml` |
| `http/cves/2026/CVE-2026-77790.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 13 条 (feed 总量 1861)

| CVE | 厂商/产品 | 名称 | 收录日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-152070](https://nvd.nist.gov/vuln/detail/CVE-2026-152070) | Acronis Acronis Backup | Acronis Backup Improper Authorization Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-152079](https://nvd.nist.gov/vuln/detail/CVE-2026-152079) | Acronis Acronis Backup | Acronis Backup OS Command Injection Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-146888](https://nvd.nist.gov/vuln/detail/CVE-2026-146888) | Mitel MiCollab | Mitel MiCollab OS Command Injection Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-146879](https://nvd.nist.gov/vuln/detail/CVE-2026-146879) | Mitel MiCollab | Mitel MiCollab Use of Hard-coded Credentials Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-146868](https://nvd.nist.gov/vuln/detail/CVE-2026-146868) | Mitel MiCollab and MiVoice | Mitel MiCollab and MiVoice Unrestricted Upload of File with Dangerous  | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-146859](https://nvd.nist.gov/vuln/detail/CVE-2026-146859) | Mitel MiCollab | Mitel MiCollab OS Command Injection Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-146857](https://nvd.nist.gov/vuln/detail/CVE-2026-146857) | Mitel MiCollab | Mitel MiCollab SQL Injection Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155117](https://nvd.nist.gov/vuln/detail/CVE-2026-155117) | Mitel MiCollab | Mitel MiCollab Untrusted Search Path Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155111](https://nvd.nist.gov/vuln/detail/CVE-2026-155111) | Mitel MiCollab | Mitel MiCollab Initialization of a Resource with an Insecure Default V | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155112](https://nvd.nist.gov/vuln/detail/CVE-2026-155112) | Mitel MiCollab | Mitel MiCollab OS Command Injection Vulnerability | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-151754](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) | Barracuda Networks Email Security Gateway (ESG) | Barracuda Email Security Gateway OS Command Injection Vulnerability | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154269](https://nvd.nist.gov/vuln/detail/CVE-2026-154269) | Drupal Core | Drupal Core Missing Authorization Vulnerability | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-133146](https://nvd.nist.gov/vuln/detail/CVE-2026-133146) | Ping Identity PingAM | Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerabilit | 2026-12-17 | 无 → 待 PoC/LLM |

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 139 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2018-0151](https://nvd.nist.gov/vuln/detail/CVE-2018-0151) | CRITICAL | 9.8 | 2018-03-28 | 无 → 待 PoC/LLM |
| [CVE-2022-44371](https://nvd.nist.gov/vuln/detail/CVE-2022-44371) | CRITICAL | 9.8 | 2022-12-07 | 无 → 待 PoC/LLM |
| [CVE-2023-1617](https://nvd.nist.gov/vuln/detail/CVE-2023-1617) | CRITICAL | 9.8 | 2023-04-14 | 无 → 待 PoC/LLM |
| [CVE-2023-4674](https://nvd.nist.gov/vuln/detail/CVE-2023-4674) | CRITICAL | 9.8 | 2023-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-2369](https://nvd.nist.gov/vuln/detail/CVE-2026-2369) | CRITICAL | 6.5 | 2026-03-19 | 无 → 待 PoC/LLM |
| [CVE-2026-80325](https://nvd.nist.gov/vuln/detail/CVE-2026-80325) | CRITICAL | 9.9 | 2026-12-02 | `http/cves/2026/CVE-2026-80325.yaml` 等 3 个 |
| [CVE-2026-146634](https://nvd.nist.gov/vuln/detail/CVE-2026-146634) | CRITICAL | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-146635](https://nvd.nist.gov/vuln/detail/CVE-2026-146635) | CRITICAL | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-146636](https://nvd.nist.gov/vuln/detail/CVE-2026-146636) | CRITICAL | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-125554](https://nvd.nist.gov/vuln/detail/CVE-2026-125554) | CRITICAL | 8.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-129213](https://nvd.nist.gov/vuln/detail/CVE-2026-129213) | CRITICAL | 8.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133381](https://nvd.nist.gov/vuln/detail/CVE-2026-133381) | CRITICAL | 8.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133382](https://nvd.nist.gov/vuln/detail/CVE-2026-133382) | CRITICAL | 8.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133383](https://nvd.nist.gov/vuln/detail/CVE-2026-133383) | CRITICAL | 8.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133386](https://nvd.nist.gov/vuln/detail/CVE-2026-133386) | CRITICAL | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-152749](https://nvd.nist.gov/vuln/detail/CVE-2026-152749) | CRITICAL | 9.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-151754](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) | CRITICAL | 9.8 | 2026-12-16 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-154719](https://nvd.nist.gov/vuln/detail/CVE-2026-154719) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154822](https://nvd.nist.gov/vuln/detail/CVE-2026-154822) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154827](https://nvd.nist.gov/vuln/detail/CVE-2026-154827) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154860](https://nvd.nist.gov/vuln/detail/CVE-2026-154860) | CRITICAL | 10.0 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-133146](https://nvd.nist.gov/vuln/detail/CVE-2026-133146) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2022-51036](https://nvd.nist.gov/vuln/detail/CVE-2022-51036) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-137380](https://nvd.nist.gov/vuln/detail/CVE-2026-137380) | CRITICAL | 9.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-122186](https://nvd.nist.gov/vuln/detail/CVE-2026-122186) | CRITICAL | 9.3 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-125148](https://nvd.nist.gov/vuln/detail/CVE-2026-125148) | CRITICAL | 9.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155181](https://nvd.nist.gov/vuln/detail/CVE-2026-155181) | CRITICAL | 9.9 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155295](https://nvd.nist.gov/vuln/detail/CVE-2026-155295) | CRITICAL | 10.0 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155597](https://nvd.nist.gov/vuln/detail/CVE-2026-155597) | CRITICAL | 9.6 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155680](https://nvd.nist.gov/vuln/detail/CVE-2026-155680) | CRITICAL | 9.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-128891](https://nvd.nist.gov/vuln/detail/CVE-2026-128891) | CRITICAL | 9.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155908](https://nvd.nist.gov/vuln/detail/CVE-2026-155908) | CRITICAL | 9.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155911](https://nvd.nist.gov/vuln/detail/CVE-2026-155911) | CRITICAL | 9.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155912](https://nvd.nist.gov/vuln/detail/CVE-2026-155912) | CRITICAL | 9.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155920](https://nvd.nist.gov/vuln/detail/CVE-2026-155920) | CRITICAL | 9.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2024-11738](https://nvd.nist.gov/vuln/detail/CVE-2024-11738) | HIGH | 5.3 | 2024-12-06 | 无 → 待 PoC/LLM |
| [CVE-2026-46680](https://nvd.nist.gov/vuln/detail/CVE-2026-46680) | HIGH | 7.8 | 2026-07-01 | 无 → 待 PoC/LLM |
| [CVE-2026-80326](https://nvd.nist.gov/vuln/detail/CVE-2026-80326) | HIGH | 8.8 | 2026-12-02 | 无 → 待 PoC/LLM |
| [CVE-2026-146633](https://nvd.nist.gov/vuln/detail/CVE-2026-146633) | HIGH | 8.1 | 2026-12-07 | 无 → 待 PoC/LLM |
| [CVE-2026-125478](https://nvd.nist.gov/vuln/detail/CVE-2026-125478) | HIGH | 7.8 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-125534](https://nvd.nist.gov/vuln/detail/CVE-2026-125534) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-125541](https://nvd.nist.gov/vuln/detail/CVE-2026-125541) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-125550](https://nvd.nist.gov/vuln/detail/CVE-2026-125550) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130104](https://nvd.nist.gov/vuln/detail/CVE-2026-130104) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130112](https://nvd.nist.gov/vuln/detail/CVE-2026-130112) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130134](https://nvd.nist.gov/vuln/detail/CVE-2026-130134) | HIGH | 7.8 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130190](https://nvd.nist.gov/vuln/detail/CVE-2026-130190) | HIGH | 6.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130194](https://nvd.nist.gov/vuln/detail/CVE-2026-130194) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130209](https://nvd.nist.gov/vuln/detail/CVE-2026-130209) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130210](https://nvd.nist.gov/vuln/detail/CVE-2026-130210) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130214](https://nvd.nist.gov/vuln/detail/CVE-2026-130214) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130258](https://nvd.nist.gov/vuln/detail/CVE-2026-130258) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130259](https://nvd.nist.gov/vuln/detail/CVE-2026-130259) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130262](https://nvd.nist.gov/vuln/detail/CVE-2026-130262) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130264](https://nvd.nist.gov/vuln/detail/CVE-2026-130264) | HIGH | 5.3 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133283](https://nvd.nist.gov/vuln/detail/CVE-2026-133283) | HIGH | 5.9 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-133372](https://nvd.nist.gov/vuln/detail/CVE-2026-133372) | HIGH | 6.6 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-144378](https://nvd.nist.gov/vuln/detail/CVE-2026-144378) | HIGH | 7.3 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145332](https://nvd.nist.gov/vuln/detail/CVE-2026-145332) | HIGH | 6.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145335](https://nvd.nist.gov/vuln/detail/CVE-2026-145335) | HIGH | 8.8 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145698](https://nvd.nist.gov/vuln/detail/CVE-2026-145698) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-150226](https://nvd.nist.gov/vuln/detail/CVE-2026-150226) | HIGH | 7.5 | 2026-12-14 | 无 → 待 PoC/LLM |
| [CVE-2026-151770](https://nvd.nist.gov/vuln/detail/CVE-2026-151770) | HIGH | 8.8 | 2026-12-14 | 无 → 待 PoC/LLM |
| [CVE-2026-152213](https://nvd.nist.gov/vuln/detail/CVE-2026-152213) | HIGH | 8.5 | 2026-12-15 | 无 → 待 PoC/LLM |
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
| [CVE-2026-145198](https://nvd.nist.gov/vuln/detail/CVE-2026-145198) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-151956](https://nvd.nist.gov/vuln/detail/CVE-2026-151956) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-152219](https://nvd.nist.gov/vuln/detail/CVE-2026-152219) | HIGH | 7.7 | 2026-12-17 | 无 → 待 PoC/LLM |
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
| [CVE-2026-155156](https://nvd.nist.gov/vuln/detail/CVE-2026-155156) | HIGH | 7.0 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155165](https://nvd.nist.gov/vuln/detail/CVE-2026-155165) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155170](https://nvd.nist.gov/vuln/detail/CVE-2026-155170) | HIGH | 8.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-119538](https://nvd.nist.gov/vuln/detail/CVE-2026-119538) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-123143](https://nvd.nist.gov/vuln/detail/CVE-2026-123143) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-136658](https://nvd.nist.gov/vuln/detail/CVE-2026-136658) | HIGH | 7.7 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-150239](https://nvd.nist.gov/vuln/detail/CVE-2026-150239) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-82831](https://nvd.nist.gov/vuln/detail/CVE-2026-82831) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-109489](https://nvd.nist.gov/vuln/detail/CVE-2026-109489) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-116716](https://nvd.nist.gov/vuln/detail/CVE-2026-116716) | HIGH | 8.6 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-124115](https://nvd.nist.gov/vuln/detail/CVE-2026-124115) | HIGH | 8.6 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-124132](https://nvd.nist.gov/vuln/detail/CVE-2026-124132) | HIGH | 8.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-125457](https://nvd.nist.gov/vuln/detail/CVE-2026-125457) | HIGH | 8.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-136560](https://nvd.nist.gov/vuln/detail/CVE-2026-136560) | HIGH | 7.4 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-139928](https://nvd.nist.gov/vuln/detail/CVE-2026-139928) | HIGH | 7.5 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155357](https://nvd.nist.gov/vuln/detail/CVE-2026-155357) | HIGH | 7.2 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155365](https://nvd.nist.gov/vuln/detail/CVE-2026-155365) | HIGH | 7.8 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155369](https://nvd.nist.gov/vuln/detail/CVE-2026-155369) | HIGH | 7.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-154579](https://nvd.nist.gov/vuln/detail/CVE-2026-154579) | HIGH | 7.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155593](https://nvd.nist.gov/vuln/detail/CVE-2026-155593) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155595](https://nvd.nist.gov/vuln/detail/CVE-2026-155595) | HIGH | 7.3 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155599](https://nvd.nist.gov/vuln/detail/CVE-2026-155599) | HIGH | 7.4 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155626](https://nvd.nist.gov/vuln/detail/CVE-2026-155626) | HIGH | 8.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155651](https://nvd.nist.gov/vuln/detail/CVE-2026-155651) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155655](https://nvd.nist.gov/vuln/detail/CVE-2026-155655) | HIGH | 7.2 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155631](https://nvd.nist.gov/vuln/detail/CVE-2026-155631) | HIGH | 7.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155645](https://nvd.nist.gov/vuln/detail/CVE-2026-155645) | HIGH | 8.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155682](https://nvd.nist.gov/vuln/detail/CVE-2026-155682) | HIGH | 8.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155794](https://nvd.nist.gov/vuln/detail/CVE-2026-155794) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155809](https://nvd.nist.gov/vuln/detail/CVE-2026-155809) | HIGH | 8.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-32855](https://nvd.nist.gov/vuln/detail/CVE-2026-32855) | HIGH | 8.6 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-32858](https://nvd.nist.gov/vuln/detail/CVE-2026-32858) | HIGH | 7.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-128888](https://nvd.nist.gov/vuln/detail/CVE-2026-128888) | HIGH | 8.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-13085](https://nvd.nist.gov/vuln/detail/CVE-2026-13085) | HIGH | 7.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-154625](https://nvd.nist.gov/vuln/detail/CVE-2026-154625) | HIGH | 7.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155490](https://nvd.nist.gov/vuln/detail/CVE-2026-155490) | HIGH | 8.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155810](https://nvd.nist.gov/vuln/detail/CVE-2026-155810) | HIGH | 7.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155890](https://nvd.nist.gov/vuln/detail/CVE-2026-155890) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155891](https://nvd.nist.gov/vuln/detail/CVE-2026-155891) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155892](https://nvd.nist.gov/vuln/detail/CVE-2026-155892) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155893](https://nvd.nist.gov/vuln/detail/CVE-2026-155893) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155895](https://nvd.nist.gov/vuln/detail/CVE-2026-155895) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155903](https://nvd.nist.gov/vuln/detail/CVE-2026-155903) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155909](https://nvd.nist.gov/vuln/detail/CVE-2026-155909) | HIGH | 7.6 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155914](https://nvd.nist.gov/vuln/detail/CVE-2026-155914) | HIGH | 7.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155915](https://nvd.nist.gov/vuln/detail/CVE-2026-155915) | HIGH | 7.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155917](https://nvd.nist.gov/vuln/detail/CVE-2026-155917) | HIGH | 7.8 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155918](https://nvd.nist.gov/vuln/detail/CVE-2026-155918) | HIGH | 7.0 | 2026-12-18 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2018-0151, CVE-2021-48030, CVE-2022-44371, CVE-2022-51036, CVE-2023-1617, CVE-2023-4674, CVE-2023-54428, CVE-2024-11738, CVE-2025-71490, CVE-2025-71496, CVE-2025-71499, CVE-2025-71500, CVE-2026-109489, CVE-2026-116716, CVE-2026-119538, CVE-2026-122186, CVE-2026-123143, CVE-2026-124075, CVE-2026-124115, CVE-2026-124132

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
