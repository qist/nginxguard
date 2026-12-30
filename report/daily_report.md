# 每日 CVE 情报报告 2026-12-29

模式: **增量**

## 1. nuclei 新增模板 (规则生成主源): 5 条

| 模板 |
|---|
| `http/cves/2026/CVE-2026-102738.yaml` |
| `http/cves/2026/CVE-2026-108107.yaml` |
| `http/cves/2026/CVE-2026-11964.yaml` |
| `http/cves/2026/CVE-2026-150156.yaml` |
| `http/cves/2026/CVE-2026-156125.yaml` |

CI 已执行转换, 草稿见 `report/draft/`;
人工审核后转入 `rule-config/combo.jsonl`(HIGH 先行, MEDIUM 评估误伤面, SKIP 不转)。

## 2. CISA KEV 新增: 4 条 (feed 总量 1874)

| CVE | 厂商/产品 | 名称 | 收录日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2026-161211](https://nvd.nist.gov/vuln/detail/CVE-2026-161211) | Validator Nu.Validator | Validator Nu.Validator Improper Control of Generation of Code Vulnerab | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-52728](https://nvd.nist.gov/vuln/detail/CVE-2026-52728) | pluginsGLPI GenericObject | pluginsGLPI GenericObject Improper Control of Generation of Code Vulne | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2020-15175](https://nvd.nist.gov/vuln/detail/CVE-2020-15175) | GLPI Project / Teclib GLPI | Teclib GLPI Files or Directories Accessible to External Parties Vulner | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-149358](https://nvd.nist.gov/vuln/detail/CVE-2026-149358) | CAREL boss Supervisors | CAREL boss Supervisors Use of Weak Credentials Vulnerability | 2026-12-29 | 无 → 待 PoC/LLM |

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 134 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2019-0813](https://nvd.nist.gov/vuln/detail/CVE-2019-0813) | CRITICAL | 9.8 | 2019-04-09 | 无 → 待 PoC/LLM |
| [CVE-2020-15175](https://nvd.nist.gov/vuln/detail/CVE-2020-15175) | CRITICAL | 7.4 | 2020-10-07 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2022-25890](https://nvd.nist.gov/vuln/detail/CVE-2022-25890) | CRITICAL | 7.4 | 2023-01-09 | 无 → 待 PoC/LLM |
| [CVE-2023-26114](https://nvd.nist.gov/vuln/detail/CVE-2023-26114) | CRITICAL | 8.2 | 2023-03-23 | 无 → 待 PoC/LLM |
| [CVE-2026-22855](https://nvd.nist.gov/vuln/detail/CVE-2026-22855) | CRITICAL | 9.1 | 2026-01-14 | 无 → 待 PoC/LLM |
| [CVE-2026-22857](https://nvd.nist.gov/vuln/detail/CVE-2026-22857) | CRITICAL | 9.8 | 2026-01-14 | 无 → 待 PoC/LLM |
| [CVE-2026-25234](https://nvd.nist.gov/vuln/detail/CVE-2026-25234) | CRITICAL | 9.8 | 2026-02-03 | 无 → 待 PoC/LLM |
| [CVE-2026-25236](https://nvd.nist.gov/vuln/detail/CVE-2026-25236) | CRITICAL | 9.8 | 2026-02-03 | 无 → 待 PoC/LLM |
| [CVE-2026-25238](https://nvd.nist.gov/vuln/detail/CVE-2026-25238) | CRITICAL | 9.8 | 2026-02-03 | 无 → 待 PoC/LLM |
| [CVE-2026-30965](https://nvd.nist.gov/vuln/detail/CVE-2026-30965) | CRITICAL | 9.1 | 2026-03-10 | `http/cves/2026/CVE-2026-30965.yaml` 等 3 个 |
| [CVE-2026-33747](https://nvd.nist.gov/vuln/detail/CVE-2026-33747) | CRITICAL | 8.4 | 2026-03-27 | 无 → 待 PoC/LLM |
| [CVE-2026-27697](https://nvd.nist.gov/vuln/detail/CVE-2026-27697) | CRITICAL | 9.8 | 2026-03-31 | 无 → 待 PoC/LLM |
| [CVE-2026-30880](https://nvd.nist.gov/vuln/detail/CVE-2026-30880) | CRITICAL | 9.8 | 2026-03-31 | 无 → 待 PoC/LLM |
| [CVE-2026-34931](https://nvd.nist.gov/vuln/detail/CVE-2026-34931) | CRITICAL | 9.6 | 2026-04-02 | 无 → 待 PoC/LLM |
| [CVE-2026-34932](https://nvd.nist.gov/vuln/detail/CVE-2026-34932) | CRITICAL | 9.3 | 2026-04-02 | 无 → 待 PoC/LLM |
| [CVE-2026-39351](https://nvd.nist.gov/vuln/detail/CVE-2026-39351) | CRITICAL | 9.1 | 2026-04-07 | 无 → 待 PoC/LLM |
| [CVE-2026-44815](https://nvd.nist.gov/vuln/detail/CVE-2026-44815) | CRITICAL | 9.8 | 2026-06-09 | 无 → 待 PoC/LLM |
| [CVE-2026-161347](https://nvd.nist.gov/vuln/detail/CVE-2026-161347) | CRITICAL | 9.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-161356](https://nvd.nist.gov/vuln/detail/CVE-2026-161356) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-161571](https://nvd.nist.gov/vuln/detail/CVE-2026-161571) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-82515](https://nvd.nist.gov/vuln/detail/CVE-2026-82515) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162000](https://nvd.nist.gov/vuln/detail/CVE-2026-162000) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162003](https://nvd.nist.gov/vuln/detail/CVE-2026-162003) | CRITICAL | 9.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-161499](https://nvd.nist.gov/vuln/detail/CVE-2026-161499) | CRITICAL | 9.9 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162051](https://nvd.nist.gov/vuln/detail/CVE-2026-162051) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162065](https://nvd.nist.gov/vuln/detail/CVE-2026-162065) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162078](https://nvd.nist.gov/vuln/detail/CVE-2026-162078) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-61522](https://nvd.nist.gov/vuln/detail/CVE-2026-61522) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-65691](https://nvd.nist.gov/vuln/detail/CVE-2026-65691) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-89014](https://nvd.nist.gov/vuln/detail/CVE-2026-89014) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-89015](https://nvd.nist.gov/vuln/detail/CVE-2026-89015) | CRITICAL | 9.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162163](https://nvd.nist.gov/vuln/detail/CVE-2026-162163) | CRITICAL | 9.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162164](https://nvd.nist.gov/vuln/detail/CVE-2026-162164) | CRITICAL | 9.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2018-8450](https://nvd.nist.gov/vuln/detail/CVE-2018-8450) | HIGH | 7.5 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8471](https://nvd.nist.gov/vuln/detail/CVE-2018-8471) | HIGH | 7.0 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8476](https://nvd.nist.gov/vuln/detail/CVE-2018-8476) | HIGH | 8.1 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8485](https://nvd.nist.gov/vuln/detail/CVE-2018-8485) | HIGH | 7.0 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8522](https://nvd.nist.gov/vuln/detail/CVE-2018-8522) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8524](https://nvd.nist.gov/vuln/detail/CVE-2018-8524) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8539](https://nvd.nist.gov/vuln/detail/CVE-2018-8539) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8544](https://nvd.nist.gov/vuln/detail/CVE-2018-8544) | HIGH | 7.5 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8550](https://nvd.nist.gov/vuln/detail/CVE-2018-8550) | HIGH | 7.0 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8552](https://nvd.nist.gov/vuln/detail/CVE-2018-8552) | HIGH | 7.5 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8553](https://nvd.nist.gov/vuln/detail/CVE-2018-8553) | HIGH | 7.4 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8554](https://nvd.nist.gov/vuln/detail/CVE-2018-8554) | HIGH | 7.0 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8561](https://nvd.nist.gov/vuln/detail/CVE-2018-8561) | HIGH | 7.0 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8562](https://nvd.nist.gov/vuln/detail/CVE-2018-8562) | HIGH | 7.0 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8570](https://nvd.nist.gov/vuln/detail/CVE-2018-8570) | HIGH | 7.5 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8573](https://nvd.nist.gov/vuln/detail/CVE-2018-8573) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8574](https://nvd.nist.gov/vuln/detail/CVE-2018-8574) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8575](https://nvd.nist.gov/vuln/detail/CVE-2018-8575) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8576](https://nvd.nist.gov/vuln/detail/CVE-2018-8576) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8577](https://nvd.nist.gov/vuln/detail/CVE-2018-8577) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8581](https://nvd.nist.gov/vuln/detail/CVE-2018-8581) | HIGH | 7.4 | 2018-11-14 | `http/cves/2018/CVE-2018-8581.yaml` 等 4 个 |
| [CVE-2018-8582](https://nvd.nist.gov/vuln/detail/CVE-2018-8582) | HIGH | 8.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8584](https://nvd.nist.gov/vuln/detail/CVE-2018-8584) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8589](https://nvd.nist.gov/vuln/detail/CVE-2018-8589) | HIGH | 7.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2018-8609](https://nvd.nist.gov/vuln/detail/CVE-2018-8609) | HIGH | 8.8 | 2018-11-14 | 无 → 待 PoC/LLM |
| [CVE-2021-21480](https://nvd.nist.gov/vuln/detail/CVE-2021-21480) | HIGH | 8.8 | 2021-03-09 | 无 → 待 PoC/LLM |
| [CVE-2023-22645](https://nvd.nist.gov/vuln/detail/CVE-2023-22645) | HIGH | 8.0 | 2023-04-19 | 无 → 待 PoC/LLM |
| [CVE-2023-26125](https://nvd.nist.gov/vuln/detail/CVE-2023-26125) | HIGH | 5.6 | 2023-05-04 | 无 → 待 PoC/LLM |
| [CVE-2024-39463](https://nvd.nist.gov/vuln/detail/CVE-2024-39463) | HIGH | 7.8 | 2024-06-25 | 无 → 待 PoC/LLM |
| [CVE-2024-39495](https://nvd.nist.gov/vuln/detail/CVE-2024-39495) | HIGH | 7.8 | 2024-07-12 | 无 → 待 PoC/LLM |
| [CVE-2024-40902](https://nvd.nist.gov/vuln/detail/CVE-2024-40902) | HIGH | 7.8 | 2024-07-12 | 无 → 待 PoC/LLM |
| [CVE-2025-9491](https://nvd.nist.gov/vuln/detail/CVE-2025-9491) | HIGH | 7.8 | 2025-08-26 | 无 → 待 PoC/LLM |
| [CVE-2026-23743](https://nvd.nist.gov/vuln/detail/CVE-2026-23743) | HIGH | 7.5 | 2026-01-28 | 无 → 待 PoC/LLM |
| [CVE-2026-25239](https://nvd.nist.gov/vuln/detail/CVE-2026-25239) | HIGH | 7.5 | 2026-02-03 | 无 → 待 PoC/LLM |
| [CVE-2026-28399](https://nvd.nist.gov/vuln/detail/CVE-2026-28399) | HIGH | 8.8 | 2026-03-02 | 无 → 待 PoC/LLM |
| [CVE-2026-28436](https://nvd.nist.gov/vuln/detail/CVE-2026-28436) | HIGH | 7.2 | 2026-03-05 | 无 → 待 PoC/LLM |
| [CVE-2026-33427](https://nvd.nist.gov/vuln/detail/CVE-2026-33427) | HIGH | 7.5 | 2026-03-21 | 无 → 待 PoC/LLM |
| [CVE-2026-30877](https://nvd.nist.gov/vuln/detail/CVE-2026-30877) | HIGH | 9.1 | 2026-03-31 | 无 → 待 PoC/LLM |
| [CVE-2026-29047](https://nvd.nist.gov/vuln/detail/CVE-2026-29047) | HIGH | 7.2 | 2026-04-06 | 无 → 待 PoC/LLM |
| [CVE-2026-34723](https://nvd.nist.gov/vuln/detail/CVE-2026-34723) | HIGH | 7.5 | 2026-04-08 | 无 → 待 PoC/LLM |
| [CVE-2026-35478](https://nvd.nist.gov/vuln/detail/CVE-2026-35478) | HIGH | 8.3 | 2026-04-08 | 无 → 待 PoC/LLM |
| [CVE-2026-32167](https://nvd.nist.gov/vuln/detail/CVE-2026-32167) | HIGH | 6.7 | 2026-04-14 | 无 → 待 PoC/LLM |
| [CVE-2026-32176](https://nvd.nist.gov/vuln/detail/CVE-2026-32176) | HIGH | 6.7 | 2026-04-14 | 无 → 待 PoC/LLM |
| [CVE-2026-40244](https://nvd.nist.gov/vuln/detail/CVE-2026-40244) | HIGH | 7.1 | 2026-04-21 | 无 → 待 PoC/LLM |
| [CVE-2026-23631](https://nvd.nist.gov/vuln/detail/CVE-2026-23631) | HIGH | 8.1 | 2026-05-05 | 无 → 待 PoC/LLM |
| [CVE-2026-55999](https://nvd.nist.gov/vuln/detail/CVE-2026-55999) | HIGH | 8.5 | 2026-07-08 | 无 → 待 PoC/LLM |
| [CVE-2026-56000](https://nvd.nist.gov/vuln/detail/CVE-2026-56000) | HIGH | 7.8 | 2026-07-08 | 无 → 待 PoC/LLM |
| [CVE-2026-56169](https://nvd.nist.gov/vuln/detail/CVE-2026-56169) | HIGH | 8.1 | 2026-07-14 | 无 → 待 PoC/LLM |
| [CVE-2026-56171](https://nvd.nist.gov/vuln/detail/CVE-2026-56171) | HIGH | 7.1 | 2026-07-17 | 无 → 待 PoC/LLM |
| [CVE-2026-19685](https://nvd.nist.gov/vuln/detail/CVE-2026-19685) | HIGH | 7.1 | 2026-08-24 | 无 → 待 PoC/LLM |
| [CVE-2026-69805](https://nvd.nist.gov/vuln/detail/CVE-2026-69805) | HIGH | 7.5 | 2026-09-08 | 无 → 待 PoC/LLM |
| [CVE-2026-52728](https://nvd.nist.gov/vuln/detail/CVE-2026-52728) | HIGH | 7.2 | 2026-12-23 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-161938](https://nvd.nist.gov/vuln/detail/CVE-2026-161938) | HIGH | 7.6 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-161950](https://nvd.nist.gov/vuln/detail/CVE-2026-161950) | HIGH | 7.4 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-161953](https://nvd.nist.gov/vuln/detail/CVE-2026-161953) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-73684](https://nvd.nist.gov/vuln/detail/CVE-2026-73684) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-73686](https://nvd.nist.gov/vuln/detail/CVE-2026-73686) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-73687](https://nvd.nist.gov/vuln/detail/CVE-2026-73687) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-161500](https://nvd.nist.gov/vuln/detail/CVE-2026-161500) | HIGH | 7.3 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-160792](https://nvd.nist.gov/vuln/detail/CVE-2026-160792) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-160793](https://nvd.nist.gov/vuln/detail/CVE-2026-160793) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-160794](https://nvd.nist.gov/vuln/detail/CVE-2026-160794) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-160795](https://nvd.nist.gov/vuln/detail/CVE-2026-160795) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-160796](https://nvd.nist.gov/vuln/detail/CVE-2026-160796) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162050](https://nvd.nist.gov/vuln/detail/CVE-2026-162050) | HIGH | 7.4 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162052](https://nvd.nist.gov/vuln/detail/CVE-2026-162052) | HIGH | 7.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162056](https://nvd.nist.gov/vuln/detail/CVE-2026-162056) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162057](https://nvd.nist.gov/vuln/detail/CVE-2026-162057) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162058](https://nvd.nist.gov/vuln/detail/CVE-2026-162058) | HIGH | 7.4 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162059](https://nvd.nist.gov/vuln/detail/CVE-2026-162059) | HIGH | 8.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162061](https://nvd.nist.gov/vuln/detail/CVE-2026-162061) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162062](https://nvd.nist.gov/vuln/detail/CVE-2026-162062) | HIGH | 8.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162071](https://nvd.nist.gov/vuln/detail/CVE-2026-162071) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162076](https://nvd.nist.gov/vuln/detail/CVE-2026-162076) | HIGH | 8.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162079](https://nvd.nist.gov/vuln/detail/CVE-2026-162079) | HIGH | 7.6 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162081](https://nvd.nist.gov/vuln/detail/CVE-2026-162081) | HIGH | 7.4 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162082](https://nvd.nist.gov/vuln/detail/CVE-2026-162082) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162083](https://nvd.nist.gov/vuln/detail/CVE-2026-162083) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-160797](https://nvd.nist.gov/vuln/detail/CVE-2026-160797) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-54392](https://nvd.nist.gov/vuln/detail/CVE-2026-54392) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-56108](https://nvd.nist.gov/vuln/detail/CVE-2026-56108) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-56110](https://nvd.nist.gov/vuln/detail/CVE-2026-56110) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-58117](https://nvd.nist.gov/vuln/detail/CVE-2026-58117) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-34418](https://nvd.nist.gov/vuln/detail/CVE-2026-34418) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-66726](https://nvd.nist.gov/vuln/detail/CVE-2026-66726) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-89016](https://nvd.nist.gov/vuln/detail/CVE-2026-89016) | HIGH | 7.2 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162146](https://nvd.nist.gov/vuln/detail/CVE-2026-162146) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162147](https://nvd.nist.gov/vuln/detail/CVE-2026-162147) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162148](https://nvd.nist.gov/vuln/detail/CVE-2026-162148) | HIGH | 7.4 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162149](https://nvd.nist.gov/vuln/detail/CVE-2026-162149) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162150](https://nvd.nist.gov/vuln/detail/CVE-2026-162150) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162151](https://nvd.nist.gov/vuln/detail/CVE-2026-162151) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162152](https://nvd.nist.gov/vuln/detail/CVE-2026-162152) | HIGH | 7.4 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162155](https://nvd.nist.gov/vuln/detail/CVE-2026-162155) | HIGH | 7.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162157](https://nvd.nist.gov/vuln/detail/CVE-2026-162157) | HIGH | 7.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162158](https://nvd.nist.gov/vuln/detail/CVE-2026-162158) | HIGH | 7.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162161](https://nvd.nist.gov/vuln/detail/CVE-2026-162161) | HIGH | 8.8 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162288](https://nvd.nist.gov/vuln/detail/CVE-2026-162288) | HIGH | 8.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162289](https://nvd.nist.gov/vuln/detail/CVE-2026-162289) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-162291](https://nvd.nist.gov/vuln/detail/CVE-2026-162291) | HIGH | 7.1 | 2026-12-29 | 无 → 待 PoC/LLM |
| [CVE-2026-89018](https://nvd.nist.gov/vuln/detail/CVE-2026-89018) | HIGH | 7.5 | 2026-12-29 | 无 → 待 PoC/LLM |

## 行动项汇总

- [ ] 审核 `report/draft/` 转换草稿, 人工确认后转入 `rule-config/combo.jsonl`
- [ ] 无 nuclei 模板的高危 CVE, 待人工/PoC/LLM 旁路分析: CVE-2018-8450, CVE-2018-8471, CVE-2018-8476, CVE-2018-8485, CVE-2018-8522, CVE-2018-8524, CVE-2018-8539, CVE-2018-8544, CVE-2018-8550, CVE-2018-8552, CVE-2018-8553, CVE-2018-8554, CVE-2018-8561, CVE-2018-8562, CVE-2018-8570, CVE-2018-8573, CVE-2018-8574, CVE-2018-8575, CVE-2018-8576, CVE-2018-8577 等 (已入队 100 条, 旁路产物见 `report/poc/` 与 `report/llm/`)

> LLM 旁路与规则入库均需人工审核, 本流水线只产出草稿与报告, 不直接改检测规则。
