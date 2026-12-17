# 每日 CVE 情报报告 2026-12-17

模式: **基线建立 (仅记录存量, 不产生行动项)**

## 1. nuclei 新增模板 (规则生成主源): 4897 条

首次运行: 4897 个存量模板记为基线, 不转换。

## 2. CISA KEV 新增: 1850 条 (feed 总量 1850)

首次运行: 1850 条存量 KEV 记为基线。

## 3. NVD 近 2 天新增高危 (CRITICAL/HIGH): 216 条

| CVE | 等级 | CVSS | 发布日 | nuclei 模板 |
|---|---|---|---|---|
| [CVE-2018-8529](https://nvd.nist.gov/vuln/detail/CVE-2018-8529) | CRITICAL | 9.8 | 2018-11-15 | 无 → 待 PoC/LLM |
| [CVE-2019-1072](https://nvd.nist.gov/vuln/detail/CVE-2019-1072) | CRITICAL | 9.8 | 2019-07-15 | 无 → 待 PoC/LLM |
| [CVE-2019-1306](https://nvd.nist.gov/vuln/detail/CVE-2019-1306) | CRITICAL | 9.8 | 2019-09-11 | 无 → 待 PoC/LLM |
| [CVE-2022-0342](https://nvd.nist.gov/vuln/detail/CVE-2022-0342) | CRITICAL | 9.8 | 2022-03-28 | `http/cves/2022/CVE-2022-0342.yaml` 等 4 个 (与KEV重复) |
| [CVE-2024-3157](https://nvd.nist.gov/vuln/detail/CVE-2024-3157) | CRITICAL | 9.6 | 2024-04-10 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) | CRITICAL | 9.8 | 2024-07-01 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2023-7249](https://nvd.nist.gov/vuln/detail/CVE-2023-7249) | CRITICAL | 9.8 | 2024-08-12 | 无 → 待 PoC/LLM |
| [CVE-2025-14087](https://nvd.nist.gov/vuln/detail/CVE-2025-14087) | CRITICAL | 5.6 | 2025-12-10 | 无 → 待 PoC/LLM |
| [CVE-2026-3894](https://nvd.nist.gov/vuln/detail/CVE-2026-3894) | CRITICAL | 9.1 | 2026-06-17 | 无 → 待 PoC/LLM |
| [CVE-2026-58072](https://nvd.nist.gov/vuln/detail/CVE-2026-58072) | CRITICAL | 9.9 | 2026-08-04 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-58073](https://nvd.nist.gov/vuln/detail/CVE-2026-58073) | CRITICAL | 9.8 | 2026-08-04 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2026-112340](https://nvd.nist.gov/vuln/detail/CVE-2026-112340) | CRITICAL | 8.2 | 2026-11-06 | 无 → 待 PoC/LLM |
| [CVE-2026-151616](https://nvd.nist.gov/vuln/detail/CVE-2026-151616) | CRITICAL | 9.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-151621](https://nvd.nist.gov/vuln/detail/CVE-2026-151621) | CRITICAL | 10.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-151623](https://nvd.nist.gov/vuln/detail/CVE-2026-151623) | CRITICAL | 10.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152160](https://nvd.nist.gov/vuln/detail/CVE-2026-152160) | CRITICAL | 10.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152163](https://nvd.nist.gov/vuln/detail/CVE-2026-152163) | CRITICAL | 10.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152164](https://nvd.nist.gov/vuln/detail/CVE-2026-152164) | CRITICAL | 10.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152638](https://nvd.nist.gov/vuln/detail/CVE-2026-152638) | CRITICAL | 9.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-112349](https://nvd.nist.gov/vuln/detail/CVE-2026-112349) | CRITICAL | 9.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2023-54427](https://nvd.nist.gov/vuln/detail/CVE-2023-54427) | CRITICAL | 9.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127430](https://nvd.nist.gov/vuln/detail/CVE-2026-127430) | CRITICAL | 9.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127434](https://nvd.nist.gov/vuln/detail/CVE-2026-127434) | CRITICAL | 9.6 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127436](https://nvd.nist.gov/vuln/detail/CVE-2026-127436) | CRITICAL | 9.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127457](https://nvd.nist.gov/vuln/detail/CVE-2026-127457) | CRITICAL | 9.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127470](https://nvd.nist.gov/vuln/detail/CVE-2026-127470) | CRITICAL | 9.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127505](https://nvd.nist.gov/vuln/detail/CVE-2026-127505) | CRITICAL | 9.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127506](https://nvd.nist.gov/vuln/detail/CVE-2026-127506) | CRITICAL | 9.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127581](https://nvd.nist.gov/vuln/detail/CVE-2026-127581) | CRITICAL | 9.0 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127583](https://nvd.nist.gov/vuln/detail/CVE-2026-127583) | CRITICAL | 9.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152952](https://nvd.nist.gov/vuln/detail/CVE-2026-152952) | CRITICAL | 9.6 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-133427](https://nvd.nist.gov/vuln/detail/CVE-2026-133427) | CRITICAL | 9.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-153349](https://nvd.nist.gov/vuln/detail/CVE-2026-153349) | CRITICAL | 10.0 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-153405](https://nvd.nist.gov/vuln/detail/CVE-2026-153405) | CRITICAL | 10.0 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154162](https://nvd.nist.gov/vuln/detail/CVE-2026-154162) | CRITICAL | 9.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-153406](https://nvd.nist.gov/vuln/detail/CVE-2026-153406) | CRITICAL | 10.0 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-73689](https://nvd.nist.gov/vuln/detail/CVE-2026-73689) | CRITICAL | 9.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154140](https://nvd.nist.gov/vuln/detail/CVE-2026-154140) | CRITICAL | 9.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154143](https://nvd.nist.gov/vuln/detail/CVE-2026-154143) | CRITICAL | 9.9 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-28706](https://nvd.nist.gov/vuln/detail/CVE-2026-28706) | CRITICAL | 9.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154632](https://nvd.nist.gov/vuln/detail/CVE-2026-154632) | CRITICAL | 9.9 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154160](https://nvd.nist.gov/vuln/detail/CVE-2026-154160) | CRITICAL | 10.0 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2016-2183](https://nvd.nist.gov/vuln/detail/CVE-2016-2183) | HIGH | 7.5 | 2016-09-01 | 无 → 待 PoC/LLM |
| [CVE-2020-0758](https://nvd.nist.gov/vuln/detail/CVE-2020-0758) | HIGH | 7.5 | 2020-03-12 | 无 → 待 PoC/LLM |
| [CVE-2020-0815](https://nvd.nist.gov/vuln/detail/CVE-2020-0815) | HIGH | 7.5 | 2020-03-12 | 无 → 待 PoC/LLM |
| [CVE-2022-26704](https://nvd.nist.gov/vuln/detail/CVE-2022-26704) | HIGH | 7.8 | 2022-05-26 | 无 → 待 PoC/LLM |
| [CVE-2022-26771](https://nvd.nist.gov/vuln/detail/CVE-2022-26771) | HIGH | 7.8 | 2022-05-26 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2022-32793](https://nvd.nist.gov/vuln/detail/CVE-2022-32793) | HIGH | 7.5 | 2022-08-24 | 无 → 待 PoC/LLM (与KEV重复) |
| [CVE-2024-37152](https://nvd.nist.gov/vuln/detail/CVE-2024-37152) | HIGH | 5.3 | 2024-06-06 | `http/cves/2024/CVE-2024-37152.yaml` 等 4 个 (与KEV重复) |
| [CVE-2012-10034](https://nvd.nist.gov/vuln/detail/CVE-2012-10034) | HIGH | 7.5 | 2025-08-05 | 无 → 待 PoC/LLM |
| [CVE-2026-31581](https://nvd.nist.gov/vuln/detail/CVE-2026-31581) | HIGH | 7.8 | 2026-04-24 | 无 → 待 PoC/LLM |
| [CVE-2026-2467](https://nvd.nist.gov/vuln/detail/CVE-2026-2467) | HIGH | 8.1 | 2026-06-17 | 无 → 待 PoC/LLM |
| [CVE-2026-2674](https://nvd.nist.gov/vuln/detail/CVE-2026-2674) | HIGH | 8.1 | 2026-06-17 | 无 → 待 PoC/LLM |
| [CVE-2026-30799](https://nvd.nist.gov/vuln/detail/CVE-2026-30799) | HIGH | 8.1 | 2026-06-17 | 无 → 待 PoC/LLM |
| [CVE-2026-102672](https://nvd.nist.gov/vuln/detail/CVE-2026-102672) | HIGH | 6.7 | 2026-10-13 | 无 → 待 PoC/LLM |
| [CVE-2026-35501](https://nvd.nist.gov/vuln/detail/CVE-2026-35501) | HIGH | 3.7 | 2026-10-21 | 无 → 待 PoC/LLM |
| [CVE-2026-50106](https://nvd.nist.gov/vuln/detail/CVE-2026-50106) | HIGH | 6.5 | 2026-10-21 | 无 → 待 PoC/LLM |
| [CVE-2026-112461](https://nvd.nist.gov/vuln/detail/CVE-2026-112461) | HIGH | 7.8 | 2026-10-26 | 无 → 待 PoC/LLM |
| [CVE-2026-112335](https://nvd.nist.gov/vuln/detail/CVE-2026-112335) | HIGH | 5.5 | 2026-11-06 | 无 → 待 PoC/LLM |
| [CVE-2026-112336](https://nvd.nist.gov/vuln/detail/CVE-2026-112336) | HIGH | 6.5 | 2026-11-06 | 无 → 待 PoC/LLM |
| [CVE-2026-112337](https://nvd.nist.gov/vuln/detail/CVE-2026-112337) | HIGH | 3.7 | 2026-11-06 | 无 → 待 PoC/LLM |
| [CVE-2026-112338](https://nvd.nist.gov/vuln/detail/CVE-2026-112338) | HIGH | 5.9 | 2026-11-06 | 无 → 待 PoC/LLM |
| [CVE-2026-114150](https://nvd.nist.gov/vuln/detail/CVE-2026-114150) | HIGH | 5.9 | 2026-11-10 | 无 → 待 PoC/LLM |
| [CVE-2026-118743](https://nvd.nist.gov/vuln/detail/CVE-2026-118743) | HIGH | 9.6 | 2026-12-04 | 无 → 待 PoC/LLM |
| [CVE-2026-122787](https://nvd.nist.gov/vuln/detail/CVE-2026-122787) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122874](https://nvd.nist.gov/vuln/detail/CVE-2026-122874) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122878](https://nvd.nist.gov/vuln/detail/CVE-2026-122878) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122910](https://nvd.nist.gov/vuln/detail/CVE-2026-122910) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122947](https://nvd.nist.gov/vuln/detail/CVE-2026-122947) | HIGH | 7.8 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122949](https://nvd.nist.gov/vuln/detail/CVE-2026-122949) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122970](https://nvd.nist.gov/vuln/detail/CVE-2026-122970) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-122972](https://nvd.nist.gov/vuln/detail/CVE-2026-122972) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-124241](https://nvd.nist.gov/vuln/detail/CVE-2026-124241) | HIGH | 7.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-124243](https://nvd.nist.gov/vuln/detail/CVE-2026-124243) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-124246](https://nvd.nist.gov/vuln/detail/CVE-2026-124246) | HIGH | 7.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130191](https://nvd.nist.gov/vuln/detail/CVE-2026-130191) | HIGH | 7.3 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130291](https://nvd.nist.gov/vuln/detail/CVE-2026-130291) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-130292](https://nvd.nist.gov/vuln/detail/CVE-2026-130292) | HIGH | 6.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-134073](https://nvd.nist.gov/vuln/detail/CVE-2026-134073) | HIGH | 6.6 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-134074](https://nvd.nist.gov/vuln/detail/CVE-2026-134074) | HIGH | 6.6 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-134075](https://nvd.nist.gov/vuln/detail/CVE-2026-134075) | HIGH | 6.6 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-134078](https://nvd.nist.gov/vuln/detail/CVE-2026-134078) | HIGH | 7.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-135342](https://nvd.nist.gov/vuln/detail/CVE-2026-135342) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-139930](https://nvd.nist.gov/vuln/detail/CVE-2026-139930) | HIGH | 7.0 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-141572](https://nvd.nist.gov/vuln/detail/CVE-2026-141572) | HIGH | 8.1 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-141583](https://nvd.nist.gov/vuln/detail/CVE-2026-141583) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-141655](https://nvd.nist.gov/vuln/detail/CVE-2026-141655) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145328](https://nvd.nist.gov/vuln/detail/CVE-2026-145328) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-145709](https://nvd.nist.gov/vuln/detail/CVE-2026-145709) | HIGH | 7.5 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-88108](https://nvd.nist.gov/vuln/detail/CVE-2026-88108) | HIGH | 5.9 | 2026-12-08 | 无 → 待 PoC/LLM |
| [CVE-2026-147994](https://nvd.nist.gov/vuln/detail/CVE-2026-147994) | HIGH | 8.1 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-147496](https://nvd.nist.gov/vuln/detail/CVE-2026-147496) | HIGH | 6.8 | 2026-12-09 | 无 → 待 PoC/LLM |
| [CVE-2026-151156](https://nvd.nist.gov/vuln/detail/CVE-2026-151156) | HIGH | 8.8 | 2026-12-14 | 无 → 待 PoC/LLM |
| [CVE-2026-151570](https://nvd.nist.gov/vuln/detail/CVE-2026-151570) | HIGH | 8.3 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-151718](https://nvd.nist.gov/vuln/detail/CVE-2026-151718) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152635](https://nvd.nist.gov/vuln/detail/CVE-2026-152635) | HIGH | 7.3 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152636](https://nvd.nist.gov/vuln/detail/CVE-2026-152636) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152644](https://nvd.nist.gov/vuln/detail/CVE-2026-152644) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-147407](https://nvd.nist.gov/vuln/detail/CVE-2026-147407) | HIGH | 7.4 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-147410](https://nvd.nist.gov/vuln/detail/CVE-2026-147410) | HIGH | 7.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152867](https://nvd.nist.gov/vuln/detail/CVE-2026-152867) | HIGH | 7.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152869](https://nvd.nist.gov/vuln/detail/CVE-2026-152869) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152871](https://nvd.nist.gov/vuln/detail/CVE-2026-152871) | HIGH | 7.4 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-114922](https://nvd.nist.gov/vuln/detail/CVE-2026-114922) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-114936](https://nvd.nist.gov/vuln/detail/CVE-2026-114936) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-115045](https://nvd.nist.gov/vuln/detail/CVE-2026-115045) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127432](https://nvd.nist.gov/vuln/detail/CVE-2026-127432) | HIGH | 8.6 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127433](https://nvd.nist.gov/vuln/detail/CVE-2026-127433) | HIGH | 7.9 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127435](https://nvd.nist.gov/vuln/detail/CVE-2026-127435) | HIGH | 8.6 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127437](https://nvd.nist.gov/vuln/detail/CVE-2026-127437) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127440](https://nvd.nist.gov/vuln/detail/CVE-2026-127440) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127441](https://nvd.nist.gov/vuln/detail/CVE-2026-127441) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127442](https://nvd.nist.gov/vuln/detail/CVE-2026-127442) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127443](https://nvd.nist.gov/vuln/detail/CVE-2026-127443) | HIGH | 8.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127444](https://nvd.nist.gov/vuln/detail/CVE-2026-127444) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127445](https://nvd.nist.gov/vuln/detail/CVE-2026-127445) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127446](https://nvd.nist.gov/vuln/detail/CVE-2026-127446) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127449](https://nvd.nist.gov/vuln/detail/CVE-2026-127449) | HIGH | 8.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127450](https://nvd.nist.gov/vuln/detail/CVE-2026-127450) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127455](https://nvd.nist.gov/vuln/detail/CVE-2026-127455) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127458](https://nvd.nist.gov/vuln/detail/CVE-2026-127458) | HIGH | 8.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127459](https://nvd.nist.gov/vuln/detail/CVE-2026-127459) | HIGH | 8.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127460](https://nvd.nist.gov/vuln/detail/CVE-2026-127460) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127461](https://nvd.nist.gov/vuln/detail/CVE-2026-127461) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127462](https://nvd.nist.gov/vuln/detail/CVE-2026-127462) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127471](https://nvd.nist.gov/vuln/detail/CVE-2026-127471) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127482](https://nvd.nist.gov/vuln/detail/CVE-2026-127482) | HIGH | 8.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127484](https://nvd.nist.gov/vuln/detail/CVE-2026-127484) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127492](https://nvd.nist.gov/vuln/detail/CVE-2026-127492) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127495](https://nvd.nist.gov/vuln/detail/CVE-2026-127495) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127501](https://nvd.nist.gov/vuln/detail/CVE-2026-127501) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127508](https://nvd.nist.gov/vuln/detail/CVE-2026-127508) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127512](https://nvd.nist.gov/vuln/detail/CVE-2026-127512) | HIGH | 7.4 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127513](https://nvd.nist.gov/vuln/detail/CVE-2026-127513) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127514](https://nvd.nist.gov/vuln/detail/CVE-2026-127514) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127515](https://nvd.nist.gov/vuln/detail/CVE-2026-127515) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127516](https://nvd.nist.gov/vuln/detail/CVE-2026-127516) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127520](https://nvd.nist.gov/vuln/detail/CVE-2026-127520) | HIGH | 8.7 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127521](https://nvd.nist.gov/vuln/detail/CVE-2026-127521) | HIGH | 8.6 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127523](https://nvd.nist.gov/vuln/detail/CVE-2026-127523) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127524](https://nvd.nist.gov/vuln/detail/CVE-2026-127524) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127525](https://nvd.nist.gov/vuln/detail/CVE-2026-127525) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127527](https://nvd.nist.gov/vuln/detail/CVE-2026-127527) | HIGH | 7.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127528](https://nvd.nist.gov/vuln/detail/CVE-2026-127528) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127529](https://nvd.nist.gov/vuln/detail/CVE-2026-127529) | HIGH | 8.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127530](https://nvd.nist.gov/vuln/detail/CVE-2026-127530) | HIGH | 7.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127531](https://nvd.nist.gov/vuln/detail/CVE-2026-127531) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127532](https://nvd.nist.gov/vuln/detail/CVE-2026-127532) | HIGH | 7.7 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127533](https://nvd.nist.gov/vuln/detail/CVE-2026-127533) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127534](https://nvd.nist.gov/vuln/detail/CVE-2026-127534) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127536](https://nvd.nist.gov/vuln/detail/CVE-2026-127536) | HIGH | 8.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127537](https://nvd.nist.gov/vuln/detail/CVE-2026-127537) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127539](https://nvd.nist.gov/vuln/detail/CVE-2026-127539) | HIGH | 7.7 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127540](https://nvd.nist.gov/vuln/detail/CVE-2026-127540) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127541](https://nvd.nist.gov/vuln/detail/CVE-2026-127541) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127542](https://nvd.nist.gov/vuln/detail/CVE-2026-127542) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127543](https://nvd.nist.gov/vuln/detail/CVE-2026-127543) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127544](https://nvd.nist.gov/vuln/detail/CVE-2026-127544) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127551](https://nvd.nist.gov/vuln/detail/CVE-2026-127551) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127573](https://nvd.nist.gov/vuln/detail/CVE-2026-127573) | HIGH | 8.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127580](https://nvd.nist.gov/vuln/detail/CVE-2026-127580) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-127582](https://nvd.nist.gov/vuln/detail/CVE-2026-127582) | HIGH | 8.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152945](https://nvd.nist.gov/vuln/detail/CVE-2026-152945) | HIGH | 7.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152963](https://nvd.nist.gov/vuln/detail/CVE-2026-152963) | HIGH | 7.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152966](https://nvd.nist.gov/vuln/detail/CVE-2026-152966) | HIGH | 7.2 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152968](https://nvd.nist.gov/vuln/detail/CVE-2026-152968) | HIGH | 7.5 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152975](https://nvd.nist.gov/vuln/detail/CVE-2026-152975) | HIGH | 8.1 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-71516](https://nvd.nist.gov/vuln/detail/CVE-2026-71516) | HIGH | 7.8 | 2026-12-15 | 无 → 待 PoC/LLM |
| [CVE-2026-152981](https://nvd.nist.gov/vuln/detail/CVE-2026-152981) | HIGH | 7.4 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-136595](https://nvd.nist.gov/vuln/detail/CVE-2026-136595) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-146672](https://nvd.nist.gov/vuln/detail/CVE-2026-146672) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-137055](https://nvd.nist.gov/vuln/detail/CVE-2026-137055) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-144219](https://nvd.nist.gov/vuln/detail/CVE-2026-144219) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-151679](https://nvd.nist.gov/vuln/detail/CVE-2026-151679) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-151959](https://nvd.nist.gov/vuln/detail/CVE-2026-151959) | HIGH | 7.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-126719](https://nvd.nist.gov/vuln/detail/CVE-2026-126719) | HIGH | 8.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-136603](https://nvd.nist.gov/vuln/detail/CVE-2026-136603) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-153093](https://nvd.nist.gov/vuln/detail/CVE-2026-153093) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-153338](https://nvd.nist.gov/vuln/detail/CVE-2026-153338) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-120576](https://nvd.nist.gov/vuln/detail/CVE-2026-120576) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-152677](https://nvd.nist.gov/vuln/detail/CVE-2026-152677) | HIGH | 8.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154124](https://nvd.nist.gov/vuln/detail/CVE-2026-154124) | HIGH | 7.7 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154172](https://nvd.nist.gov/vuln/detail/CVE-2026-154172) | HIGH | 8.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154228](https://nvd.nist.gov/vuln/detail/CVE-2026-154228) | HIGH | 8.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-73690](https://nvd.nist.gov/vuln/detail/CVE-2026-73690) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-131525](https://nvd.nist.gov/vuln/detail/CVE-2026-131525) | HIGH | 7.4 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154227](https://nvd.nist.gov/vuln/detail/CVE-2026-154227) | HIGH | 8.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154353](https://nvd.nist.gov/vuln/detail/CVE-2026-154353) | HIGH | 7.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154354](https://nvd.nist.gov/vuln/detail/CVE-2026-154354) | HIGH | 7.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154368](https://nvd.nist.gov/vuln/detail/CVE-2026-154368) | HIGH | 8.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154385](https://nvd.nist.gov/vuln/detail/CVE-2026-154385) | HIGH | 7.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154389](https://nvd.nist.gov/vuln/detail/CVE-2026-154389) | HIGH | 7.2 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154141](https://nvd.nist.gov/vuln/detail/CVE-2026-154141) | HIGH | 7.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154152](https://nvd.nist.gov/vuln/detail/CVE-2026-154152) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154156](https://nvd.nist.gov/vuln/detail/CVE-2026-154156) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154195](https://nvd.nist.gov/vuln/detail/CVE-2026-154195) | HIGH | 7.0 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154197](https://nvd.nist.gov/vuln/detail/CVE-2026-154197) | HIGH | 7.0 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154329](https://nvd.nist.gov/vuln/detail/CVE-2026-154329) | HIGH | 8.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154433](https://nvd.nist.gov/vuln/detail/CVE-2026-154433) | HIGH | 7.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154484](https://nvd.nist.gov/vuln/detail/CVE-2026-154484) | HIGH | 8.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-32793](https://nvd.nist.gov/vuln/detail/CVE-2026-32793) | HIGH | 8.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-33562](https://nvd.nist.gov/vuln/detail/CVE-2026-33562) | HIGH | 8.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-33564](https://nvd.nist.gov/vuln/detail/CVE-2026-33564) | HIGH | 7.6 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-35557](https://nvd.nist.gov/vuln/detail/CVE-2026-35557) | HIGH | 7.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-40428](https://nvd.nist.gov/vuln/detail/CVE-2026-40428) | HIGH | 7.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-40696](https://nvd.nist.gov/vuln/detail/CVE-2026-40696) | HIGH | 8.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-41638](https://nvd.nist.gov/vuln/detail/CVE-2026-41638) | HIGH | 8.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-42053](https://nvd.nist.gov/vuln/detail/CVE-2026-42053) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-42054](https://nvd.nist.gov/vuln/detail/CVE-2026-42054) | HIGH | 7.3 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-42059](https://nvd.nist.gov/vuln/detail/CVE-2026-42059) | HIGH | 7.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-42060](https://nvd.nist.gov/vuln/detail/CVE-2026-42060) | HIGH | 7.1 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154158](https://nvd.nist.gov/vuln/detail/CVE-2026-154158) | HIGH | 8.8 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154159](https://nvd.nist.gov/vuln/detail/CVE-2026-154159) | HIGH | 7.5 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154639](https://nvd.nist.gov/vuln/detail/CVE-2026-154639) | HIGH | 8.4 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-93692](https://nvd.nist.gov/vuln/detail/CVE-2026-93692) | HIGH | 7.6 | 2026-12-16 | 无 → 待 PoC/LLM |
| [CVE-2026-154418](https://nvd.nist.gov/vuln/detail/CVE-2026-154418) | HIGH | 7.3 | 2026-12-17 | 无 → 待 PoC/LLM |

