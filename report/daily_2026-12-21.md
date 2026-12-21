# 每日 CVE 情报报告 2026-12-21

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 6 条

| 模板 |
|---|
| `http/cves/2019/CVE-2019-1003029.yaml` |
| `http/cves/2025/CVE-2025-15030.yaml` |
| `http/cves/2026/CVE-2026-120705.yaml` |
| `http/cves/2026/CVE-2026-123349.yaml` |
| `http/cves/2026/CVE-2026-143945.yaml` |
| `http/cves/2026/CVE-2026-71203.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 0 条 (feed 总量 1861)

无新增。

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 222 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2022-0080](https://nvd.nist.gov/vuln/detail/CVE-2022-0080) | CRITICAL | 9.8 | 2022-01-02 | 无 → 待 PoC/LLM |
| [CVE-2023-24000](https://nvd.nist.gov/vuln/detail/CVE-2023-24000) | CRITICAL | 8.2 | 2023-10-31 | `http/cves/2023/CVE-2023-24000.yaml` 等 3 个 |
| [CVE-2023-24410](https://nvd.nist.gov/vuln/detail/CVE-2023-24410) | CRITICAL | 5.5 | 2023-10-31 | 无 → 待 PoC/LLM |
| [CVE-2023-31212](https://nvd.nist.gov/vuln/detail/CVE-2023-31212) | CRITICAL | 8.5 | 2023-10-31 | 无 → 待 PoC/LLM |
| [CVE-2023-33927](https://nvd.nist.gov/vuln/detail/CVE-2023-33927) | CRITICAL | 7.6 | 2023-10-31 | 无 → 待 PoC/LLM |
| [CVE-2023-36508](https://nvd.nist.gov/vuln/detail/CVE-2023-36508) | CRITICAL | 7.6 | 2023-10-31 | 无 → 待 PoC/LLM |
| [CVE-2022-47588](https://nvd.nist.gov/vuln/detail/CVE-2022-47588) | CRITICAL | 6.7 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-34383](https://nvd.nist.gov/vuln/detail/CVE-2023-34383) | CRITICAL | 8.5 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-41652](https://nvd.nist.gov/vuln/detail/CVE-2023-41652) | CRITICAL | 8.2 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2022-45805](https://nvd.nist.gov/vuln/detail/CVE-2022-45805) | CRITICAL | 8.2 | 2023-11-03 | `http/cves/2022/CVE-2022-45805.yaml` 等 3 个 |
| [CVE-2022-46808](https://nvd.nist.gov/vuln/detail/CVE-2022-46808) | CRITICAL | 8.2 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2022-46859](https://nvd.nist.gov/vuln/detail/CVE-2022-46859) | CRITICAL | 8.5 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2022-47426](https://nvd.nist.gov/vuln/detail/CVE-2022-47426) | CRITICAL | 6.0 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2022-47445](https://nvd.nist.gov/vuln/detail/CVE-2022-47445) | CRITICAL | 8.2 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-26015](https://nvd.nist.gov/vuln/detail/CVE-2023-26015) | CRITICAL | 7.1 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2022-46818](https://nvd.nist.gov/vuln/detail/CVE-2022-46818) | CRITICAL | 8.2 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-25700](https://nvd.nist.gov/vuln/detail/CVE-2023-25700) | CRITICAL | 8.2 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-36529](https://nvd.nist.gov/vuln/detail/CVE-2023-36529) | CRITICAL | 9.9 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2022-47420](https://nvd.nist.gov/vuln/detail/CVE-2022-47420) | CRITICAL | 6.4 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2022-47428](https://nvd.nist.gov/vuln/detail/CVE-2022-47428) | CRITICAL | 6.7 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-28748](https://nvd.nist.gov/vuln/detail/CVE-2023-28748) | CRITICAL | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-35911](https://nvd.nist.gov/vuln/detail/CVE-2023-35911) | CRITICAL | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-41685](https://nvd.nist.gov/vuln/detail/CVE-2023-41685) | CRITICAL | 7.6 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-45001](https://nvd.nist.gov/vuln/detail/CVE-2023-45001) | CRITICAL | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-45046](https://nvd.nist.gov/vuln/detail/CVE-2023-45046) | CRITICAL | 5.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-45055](https://nvd.nist.gov/vuln/detail/CVE-2023-45055) | CRITICAL | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-45069](https://nvd.nist.gov/vuln/detail/CVE-2023-45069) | CRITICAL | 7.6 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-45074](https://nvd.nist.gov/vuln/detail/CVE-2023-45074) | CRITICAL | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-45657](https://nvd.nist.gov/vuln/detail/CVE-2023-45657) | CRITICAL | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2022-45357](https://nvd.nist.gov/vuln/detail/CVE-2022-45357) | CRITICAL | 6.1 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-46802](https://nvd.nist.gov/vuln/detail/CVE-2022-46802) | CRITICAL | 6.1 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2023-22719](https://nvd.nist.gov/vuln/detail/CVE-2023-22719) | CRITICAL | 4.7 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2023-23796](https://nvd.nist.gov/vuln/detail/CVE-2023-23796) | CRITICAL | 4.7 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-45360](https://nvd.nist.gov/vuln/detail/CVE-2022-45360) | CRITICAL | 4.7 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-45370](https://nvd.nist.gov/vuln/detail/CVE-2022-45370) | CRITICAL | 6.1 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-45810](https://nvd.nist.gov/vuln/detail/CVE-2022-45810) | CRITICAL | 4.7 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2024-1739](https://nvd.nist.gov/vuln/detail/CVE-2024-1739) | CRITICAL | 9.1 | 2024-04-16 | 无 → 待 PoC/LLM |
| [CVE-2024-5982](https://nvd.nist.gov/vuln/detail/CVE-2024-5982) | CRITICAL | 9.8 | 2024-10-29 | 无 → 待 PoC/LLM |
| [CVE-2024-7475](https://nvd.nist.gov/vuln/detail/CVE-2024-7475) | CRITICAL | 9.1 | 2024-10-29 | 无 → 待 PoC/LLM |
| [CVE-2021-3838](https://nvd.nist.gov/vuln/detail/CVE-2021-3838) | CRITICAL | 9.8 | 2024-11-15 | 无 → 待 PoC/LLM |
| [CVE-2021-3902](https://nvd.nist.gov/vuln/detail/CVE-2021-3902) | CRITICAL | 9.8 | 2024-11-15 | 无 → 待 PoC/LLM |
| [CVE-2022-1884](https://nvd.nist.gov/vuln/detail/CVE-2022-1884) | CRITICAL | 9.8 | 2024-11-15 | 无 → 待 PoC/LLM |
| [CVE-2026-59090](https://nvd.nist.gov/vuln/detail/CVE-2026-59090) | CRITICAL | 8.4 | 2026-08-10 | 无 → 待 PoC/LLM |
| [CVE-2026-95792](https://nvd.nist.gov/vuln/detail/CVE-2026-95792) | CRITICAL | 8.1 | 2026-12-01 | 无 → 待 PoC/LLM |
| [CVE-2026-137296](https://nvd.nist.gov/vuln/detail/CVE-2026-137296) | CRITICAL | 9.0 | 2026-12-01 | 无 → 待 PoC/LLM |
| [CVE-2026-137297](https://nvd.nist.gov/vuln/detail/CVE-2026-137297) | CRITICAL | 8.3 | 2026-12-01 | 无 → 待 PoC/LLM |
| [CVE-2026-137300](https://nvd.nist.gov/vuln/detail/CVE-2026-137300) | CRITICAL | 7.3 | 2026-12-01 | 无 → 待 PoC/LLM |
| [CVE-2026-124096](https://nvd.nist.gov/vuln/detail/CVE-2026-124096) | CRITICAL | 8.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-151898](https://nvd.nist.gov/vuln/detail/CVE-2026-151898) | CRITICAL | 9.1 | 2026-12-14 | 无 → 待 PoC/LLM |
| [CVE-2026-155111](https://nvd.nist.gov/vuln/detail/CVE-2026-155111) | CRITICAL | 8.1 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155967](https://nvd.nist.gov/vuln/detail/CVE-2026-155967) | CRITICAL | 9.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155968](https://nvd.nist.gov/vuln/detail/CVE-2026-155968) | CRITICAL | 9.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155970](https://nvd.nist.gov/vuln/detail/CVE-2026-155970) | CRITICAL | 9.9 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155988](https://nvd.nist.gov/vuln/detail/CVE-2026-155988) | CRITICAL | 9.9 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155989](https://nvd.nist.gov/vuln/detail/CVE-2026-155989) | CRITICAL | 10.0 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155991](https://nvd.nist.gov/vuln/detail/CVE-2026-155991) | CRITICAL | 10.0 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156112](https://nvd.nist.gov/vuln/detail/CVE-2026-156112) | CRITICAL | 9.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156125](https://nvd.nist.gov/vuln/detail/CVE-2026-156125) | CRITICAL | 9.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156191](https://nvd.nist.gov/vuln/detail/CVE-2026-156191) | CRITICAL | 10.0 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156196](https://nvd.nist.gov/vuln/detail/CVE-2026-156196) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156197](https://nvd.nist.gov/vuln/detail/CVE-2026-156197) | CRITICAL | 9.9 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156211](https://nvd.nist.gov/vuln/detail/CVE-2026-156211) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156212](https://nvd.nist.gov/vuln/detail/CVE-2026-156212) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156215](https://nvd.nist.gov/vuln/detail/CVE-2026-156215) | CRITICAL | 9.9 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156218](https://nvd.nist.gov/vuln/detail/CVE-2026-156218) | CRITICAL | 9.9 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156226](https://nvd.nist.gov/vuln/detail/CVE-2026-156226) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156232](https://nvd.nist.gov/vuln/detail/CVE-2026-156232) | CRITICAL | 9.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156239](https://nvd.nist.gov/vuln/detail/CVE-2026-156239) | CRITICAL | 9.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156240](https://nvd.nist.gov/vuln/detail/CVE-2026-156240) | CRITICAL | 9.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156245](https://nvd.nist.gov/vuln/detail/CVE-2026-156245) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156256](https://nvd.nist.gov/vuln/detail/CVE-2026-156256) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156281](https://nvd.nist.gov/vuln/detail/CVE-2026-156281) | CRITICAL | 10.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156338](https://nvd.nist.gov/vuln/detail/CVE-2026-156338) | CRITICAL | 9.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156347](https://nvd.nist.gov/vuln/detail/CVE-2026-156347) | CRITICAL | 9.6 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156530](https://nvd.nist.gov/vuln/detail/CVE-2026-156530) | CRITICAL | 9.9 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-155815](https://nvd.nist.gov/vuln/detail/CVE-2026-155815) | CRITICAL | 9.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156925](https://nvd.nist.gov/vuln/detail/CVE-2026-156925) | CRITICAL | 9.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156935](https://nvd.nist.gov/vuln/detail/CVE-2026-156935) | CRITICAL | 9.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156964](https://nvd.nist.gov/vuln/detail/CVE-2026-156964) | CRITICAL | 9.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2022-44533](https://nvd.nist.gov/vuln/detail/CVE-2022-44533) | HIGH | 7.2 | 2022-12-12 | 无 → 待 PoC/LLM |
| [CVE-2022-45048](https://nvd.nist.gov/vuln/detail/CVE-2022-45048) | HIGH | 8.4 | 2023-05-05 | 无 → 待 PoC/LLM |
| [CVE-2023-24506](https://nvd.nist.gov/vuln/detail/CVE-2023-24506) | HIGH | 7.5 | 2023-05-08 | 无 → 待 PoC/LLM |
| [CVE-2023-25047](https://nvd.nist.gov/vuln/detail/CVE-2023-25047) | HIGH | 5.5 | 2023-10-31 | 无 → 待 PoC/LLM |
| [CVE-2023-28777](https://nvd.nist.gov/vuln/detail/CVE-2023-28777) | HIGH | 8.5 | 2023-10-31 | 无 → 待 PoC/LLM |
| [CVE-2023-25800](https://nvd.nist.gov/vuln/detail/CVE-2023-25800) | HIGH | 8.1 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-25990](https://nvd.nist.gov/vuln/detail/CVE-2023-25990) | HIGH | 7.1 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-32121](https://nvd.nist.gov/vuln/detail/CVE-2023-32121) | HIGH | 7.6 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-32508](https://nvd.nist.gov/vuln/detail/CVE-2023-32508) | HIGH | 7.6 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-34179](https://nvd.nist.gov/vuln/detail/CVE-2023-34179) | HIGH | 7.6 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-41725](https://nvd.nist.gov/vuln/detail/CVE-2023-41725) | HIGH | 7.8 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-41726](https://nvd.nist.gov/vuln/detail/CVE-2023-41726) | HIGH | 7.8 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-36677](https://nvd.nist.gov/vuln/detail/CVE-2023-36677) | HIGH | 8.3 | 2023-11-03 | 无 → 待 PoC/LLM |
| [CVE-2023-35910](https://nvd.nist.gov/vuln/detail/CVE-2023-35910) | HIGH | 8.5 | 2023-11-04 | 无 → 待 PoC/LLM |
| [CVE-2023-38391](https://nvd.nist.gov/vuln/detail/CVE-2023-38391) | HIGH | 6.7 | 2023-11-04 | 无 → 待 PoC/LLM |
| [CVE-2023-40215](https://nvd.nist.gov/vuln/detail/CVE-2023-40215) | HIGH | 7.6 | 2023-11-04 | 无 → 待 PoC/LLM |
| [CVE-2023-46084](https://nvd.nist.gov/vuln/detail/CVE-2023-46084) | HIGH | 8.5 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-46821](https://nvd.nist.gov/vuln/detail/CVE-2023-46821) | HIGH | 7.6 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-46823](https://nvd.nist.gov/vuln/detail/CVE-2023-46823) | HIGH | 7.6 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-47182](https://nvd.nist.gov/vuln/detail/CVE-2023-47182) | HIGH | 7.1 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-46775](https://nvd.nist.gov/vuln/detail/CVE-2023-46775) | HIGH | 4.3 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-46776](https://nvd.nist.gov/vuln/detail/CVE-2023-46776) | HIGH | 4.3 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-46777](https://nvd.nist.gov/vuln/detail/CVE-2023-46777) | HIGH | 5.4 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-46778](https://nvd.nist.gov/vuln/detail/CVE-2023-46778) | HIGH | 4.3 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2023-5823](https://nvd.nist.gov/vuln/detail/CVE-2023-5823) | HIGH | 4.3 | 2023-11-06 | 无 → 待 PoC/LLM |
| [CVE-2022-45350](https://nvd.nist.gov/vuln/detail/CVE-2022-45350) | HIGH | 5.8 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-47442](https://nvd.nist.gov/vuln/detail/CVE-2022-47442) | HIGH | 5.8 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2023-23678](https://nvd.nist.gov/vuln/detail/CVE-2023-23678) | HIGH | 4.0 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2023-36527](https://nvd.nist.gov/vuln/detail/CVE-2023-36527) | HIGH | 4.7 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-41616](https://nvd.nist.gov/vuln/detail/CVE-2022-41616) | HIGH | 7.6 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2022-47181](https://nvd.nist.gov/vuln/detail/CVE-2022-47181) | HIGH | 4.3 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2023-41798](https://nvd.nist.gov/vuln/detail/CVE-2023-41798) | HIGH | 5.1 | 2023-11-07 | 无 → 待 PoC/LLM |
| [CVE-2023-47237](https://nvd.nist.gov/vuln/detail/CVE-2023-47237) | HIGH | 5.4 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-47238](https://nvd.nist.gov/vuln/detail/CVE-2023-47238) | HIGH | 4.3 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-34171](https://nvd.nist.gov/vuln/detail/CVE-2023-34171) | HIGH | 5.4 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-32602](https://nvd.nist.gov/vuln/detail/CVE-2023-32602) | HIGH | 4.3 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-32739](https://nvd.nist.gov/vuln/detail/CVE-2023-32739) | HIGH | 4.3 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-32093](https://nvd.nist.gov/vuln/detail/CVE-2023-32093) | HIGH | 5.4 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-32125](https://nvd.nist.gov/vuln/detail/CVE-2023-32125) | HIGH | 4.3 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-32500](https://nvd.nist.gov/vuln/detail/CVE-2023-32500) | HIGH | 5.4 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-32501](https://nvd.nist.gov/vuln/detail/CVE-2023-32501) | HIGH | 4.3 | 2023-11-09 | 无 → 待 PoC/LLM |
| [CVE-2023-29428](https://nvd.nist.gov/vuln/detail/CVE-2023-29428) | HIGH | 5.3 | 2023-11-10 | 无 → 待 PoC/LLM |
| [CVE-2021-3600](https://nvd.nist.gov/vuln/detail/CVE-2021-3600) | HIGH | 7.8 | 2024-01-08 | 无 → 待 PoC/LLM |
| [CVE-2024-36971](https://nvd.nist.gov/vuln/detail/CVE-2024-36971) | HIGH | 7.8 | 2024-06-10 | 无 → 待 PoC/LLM |
| [CVE-2024-39479](https://nvd.nist.gov/vuln/detail/CVE-2024-39479) | HIGH | 7.8 | 2024-07-05 | 无 → 待 PoC/LLM |
| [CVE-2024-8914](https://nvd.nist.gov/vuln/detail/CVE-2024-8914) | HIGH | 7.2 | 2024-09-25 | 无 → 待 PoC/LLM |
| [CVE-2024-3379](https://nvd.nist.gov/vuln/detail/CVE-2024-3379) | HIGH | 8.1 | 2024-11-14 | 无 → 待 PoC/LLM |
| [CVE-2024-3501](https://nvd.nist.gov/vuln/detail/CVE-2024-3501) | HIGH | 8.1 | 2024-11-14 | 无 → 待 PoC/LLM |
| [CVE-2024-3502](https://nvd.nist.gov/vuln/detail/CVE-2024-3502) | HIGH | 8.1 | 2024-11-14 | 无 → 待 PoC/LLM |
| [CVE-2024-3760](https://nvd.nist.gov/vuln/detail/CVE-2024-3760) | HIGH | 7.5 | 2024-11-14 | 无 → 待 PoC/LLM |
| [CVE-2021-3742](https://nvd.nist.gov/vuln/detail/CVE-2021-3742) | HIGH | 8.8 | 2024-11-15 | 无 → 待 PoC/LLM |
| [CVE-2024-50282](https://nvd.nist.gov/vuln/detail/CVE-2024-50282) | HIGH | 7.8 | 2024-11-19 | 无 → 待 PoC/LLM |
| [CVE-2024-39847](https://nvd.nist.gov/vuln/detail/CVE-2024-39847) | HIGH | 7.5 | 2026-04-30 | 无 → 待 PoC/LLM |
| [CVE-2026-58380](https://nvd.nist.gov/vuln/detail/CVE-2026-58380) | HIGH | 7.3 | 2026-07-06 | 无 → 待 PoC/LLM |
| [CVE-2026-64001](https://nvd.nist.gov/vuln/detail/CVE-2026-64001) | HIGH | 7.8 | 2026-07-19 | 无 → 待 PoC/LLM |
| [CVE-2026-98118](https://nvd.nist.gov/vuln/detail/CVE-2026-98118) | HIGH | 7.1 | 2026-09-25 | 无 → 待 PoC/LLM |
| [CVE-2026-76411](https://nvd.nist.gov/vuln/detail/CVE-2026-76411) | HIGH | 7.5 | 2026-11-18 | 无 → 待 PoC/LLM |
| [CVE-2026-76414](https://nvd.nist.gov/vuln/detail/CVE-2026-76414) | HIGH | 7.5 | 2026-11-18 | 无 → 待 PoC/LLM |
| [CVE-2026-133106](https://nvd.nist.gov/vuln/detail/CVE-2026-133106) | HIGH | 6.8 | 2026-11-19 | 无 → 待 PoC/LLM |
| [CVE-2026-137301](https://nvd.nist.gov/vuln/detail/CVE-2026-137301) | HIGH | 7.3 | 2026-12-01 | 无 → 待 PoC/LLM |
| [CVE-2026-137303](https://nvd.nist.gov/vuln/detail/CVE-2026-137303) | HIGH | 7.1 | 2026-12-01 | 无 → 待 PoC/LLM |
| [CVE-2026-124090](https://nvd.nist.gov/vuln/detail/CVE-2026-124090) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-124100](https://nvd.nist.gov/vuln/detail/CVE-2026-124100) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-124107](https://nvd.nist.gov/vuln/detail/CVE-2026-124107) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-124109](https://nvd.nist.gov/vuln/detail/CVE-2026-124109) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130250](https://nvd.nist.gov/vuln/detail/CVE-2026-130250) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-135321](https://nvd.nist.gov/vuln/detail/CVE-2026-135321) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-135322](https://nvd.nist.gov/vuln/detail/CVE-2026-135322) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-135325](https://nvd.nist.gov/vuln/detail/CVE-2026-135325) | HIGH | 5.3 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-141284](https://nvd.nist.gov/vuln/detail/CVE-2026-141284) | HIGH | 7.1 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-155356](https://nvd.nist.gov/vuln/detail/CVE-2026-155356) | HIGH | 8.7 | 2026-12-17 | 无 → 待 PoC/LLM |
| [CVE-2026-151236](https://nvd.nist.gov/vuln/detail/CVE-2026-151236) | HIGH | 7.5 | 2026-12-18 | 无 → 待 PoC/LLM |
| [CVE-2026-155971](https://nvd.nist.gov/vuln/detail/CVE-2026-155971) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155979](https://nvd.nist.gov/vuln/detail/CVE-2026-155979) | HIGH | 7.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155982](https://nvd.nist.gov/vuln/detail/CVE-2026-155982) | HIGH | 7.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155985](https://nvd.nist.gov/vuln/detail/CVE-2026-155985) | HIGH | 7.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-155992](https://nvd.nist.gov/vuln/detail/CVE-2026-155992) | HIGH | 7.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156004](https://nvd.nist.gov/vuln/detail/CVE-2026-156004) | HIGH | 8.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156006](https://nvd.nist.gov/vuln/detail/CVE-2026-156006) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156008](https://nvd.nist.gov/vuln/detail/CVE-2026-156008) | HIGH | 8.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156010](https://nvd.nist.gov/vuln/detail/CVE-2026-156010) | HIGH | 7.2 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156016](https://nvd.nist.gov/vuln/detail/CVE-2026-156016) | HIGH | 8.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156018](https://nvd.nist.gov/vuln/detail/CVE-2026-156018) | HIGH | 8.8 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156020](https://nvd.nist.gov/vuln/detail/CVE-2026-156020) | HIGH | 8.3 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156022](https://nvd.nist.gov/vuln/detail/CVE-2026-156022) | HIGH | 7.6 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156024](https://nvd.nist.gov/vuln/detail/CVE-2026-156024) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156026](https://nvd.nist.gov/vuln/detail/CVE-2026-156026) | HIGH | 7.7 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156062](https://nvd.nist.gov/vuln/detail/CVE-2026-156062) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156078](https://nvd.nist.gov/vuln/detail/CVE-2026-156078) | HIGH | 7.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156092](https://nvd.nist.gov/vuln/detail/CVE-2026-156092) | HIGH | 8.0 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156094](https://nvd.nist.gov/vuln/detail/CVE-2026-156094) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156098](https://nvd.nist.gov/vuln/detail/CVE-2026-156098) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156100](https://nvd.nist.gov/vuln/detail/CVE-2026-156100) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156102](https://nvd.nist.gov/vuln/detail/CVE-2026-156102) | HIGH | 8.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156127](https://nvd.nist.gov/vuln/detail/CVE-2026-156127) | HIGH | 7.6 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156144](https://nvd.nist.gov/vuln/detail/CVE-2026-156144) | HIGH | 8.7 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-85461](https://nvd.nist.gov/vuln/detail/CVE-2026-85461) | HIGH | 7.5 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-85470](https://nvd.nist.gov/vuln/detail/CVE-2026-85470) | HIGH | 7.1 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-85472](https://nvd.nist.gov/vuln/detail/CVE-2026-85472) | HIGH | 8.6 | 2026-12-20 | 无 → 待 PoC/LLM |
| [CVE-2026-156221](https://nvd.nist.gov/vuln/detail/CVE-2026-156221) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156223](https://nvd.nist.gov/vuln/detail/CVE-2026-156223) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156235](https://nvd.nist.gov/vuln/detail/CVE-2026-156235) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156242](https://nvd.nist.gov/vuln/detail/CVE-2026-156242) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156250](https://nvd.nist.gov/vuln/detail/CVE-2026-156250) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156341](https://nvd.nist.gov/vuln/detail/CVE-2026-156341) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156350](https://nvd.nist.gov/vuln/detail/CVE-2026-156350) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156535](https://nvd.nist.gov/vuln/detail/CVE-2026-156535) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-19236](https://nvd.nist.gov/vuln/detail/CVE-2026-19236) | HIGH | 8.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-2353](https://nvd.nist.gov/vuln/detail/CVE-2026-2353) | HIGH | 7.2 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156252](https://nvd.nist.gov/vuln/detail/CVE-2026-156252) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156644](https://nvd.nist.gov/vuln/detail/CVE-2026-156644) | HIGH | 7.7 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156764](https://nvd.nist.gov/vuln/detail/CVE-2026-156764) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156766](https://nvd.nist.gov/vuln/detail/CVE-2026-156766) | HIGH | 8.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156768](https://nvd.nist.gov/vuln/detail/CVE-2026-156768) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156770](https://nvd.nist.gov/vuln/detail/CVE-2026-156770) | HIGH | 7.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156780](https://nvd.nist.gov/vuln/detail/CVE-2026-156780) | HIGH | 7.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156784](https://nvd.nist.gov/vuln/detail/CVE-2026-156784) | HIGH | 8.0 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156788](https://nvd.nist.gov/vuln/detail/CVE-2026-156788) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-155421](https://nvd.nist.gov/vuln/detail/CVE-2026-155421) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156846](https://nvd.nist.gov/vuln/detail/CVE-2026-156846) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156850](https://nvd.nist.gov/vuln/detail/CVE-2026-156850) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156852](https://nvd.nist.gov/vuln/detail/CVE-2026-156852) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156854](https://nvd.nist.gov/vuln/detail/CVE-2026-156854) | HIGH | 7.2 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-146849](https://nvd.nist.gov/vuln/detail/CVE-2026-146849) | HIGH | 8.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-70625](https://nvd.nist.gov/vuln/detail/CVE-2026-70625) | HIGH | 8.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156521](https://nvd.nist.gov/vuln/detail/CVE-2026-156521) | HIGH | 7.3 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156922](https://nvd.nist.gov/vuln/detail/CVE-2026-156922) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156926](https://nvd.nist.gov/vuln/detail/CVE-2026-156926) | HIGH | 8.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156927](https://nvd.nist.gov/vuln/detail/CVE-2026-156927) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156928](https://nvd.nist.gov/vuln/detail/CVE-2026-156928) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156932](https://nvd.nist.gov/vuln/detail/CVE-2026-156932) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156933](https://nvd.nist.gov/vuln/detail/CVE-2026-156933) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156934](https://nvd.nist.gov/vuln/detail/CVE-2026-156934) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156936](https://nvd.nist.gov/vuln/detail/CVE-2026-156936) | HIGH | 8.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156937](https://nvd.nist.gov/vuln/detail/CVE-2026-156937) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156938](https://nvd.nist.gov/vuln/detail/CVE-2026-156938) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156939](https://nvd.nist.gov/vuln/detail/CVE-2026-156939) | HIGH | 7.8 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156952](https://nvd.nist.gov/vuln/detail/CVE-2026-156952) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156956](https://nvd.nist.gov/vuln/detail/CVE-2026-156956) | HIGH | 7.5 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156960](https://nvd.nist.gov/vuln/detail/CVE-2026-156960) | HIGH | 7.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156962](https://nvd.nist.gov/vuln/detail/CVE-2026-156962) | HIGH | 7.1 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156963](https://nvd.nist.gov/vuln/detail/CVE-2026-156963) | HIGH | 8.2 | 2026-12-21 | 无 → 待 PoC/LLM |
| [CVE-2026-156965](https://nvd.nist.gov/vuln/detail/CVE-2026-156965) | HIGH | 7.1 | 2026-12-21 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2021-3600, CVE-2021-3742, CVE-2021-3838, CVE-2021-3902, CVE-2022-0080, CVE-2022-1884, CVE-2022-41616, CVE-2022-44533, CVE-2022-45048, CVE-2022-45350, CVE-2022-45357, CVE-2022-45360, CVE-2022-45370, CVE-2022-45810, CVE-2022-46802, CVE-2022-46808, CVE-2022-46818, CVE-2022-46859, CVE-2022-47181, CVE-2022-47420 等 (已入队 100 条, 旁路产物见 `report/poc/` 与 `report/llm/`)

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
