# LLM 旁路转换报告 2026-12-29

模型: `mistral` | 本轮处理 3 条 (补跑失败条目) | 当日累计 8 条 | 当日草稿 2 条 | 队列剩余 16 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2022-37454 | SKIP | HIGH | CVE-2022-37454 is a vulnerability in the Keccak XKCP SHA-3 reference C library implementation (sponge function interface). It is a library-level integer/buffer overflow triggered by specific internal  |
| CVE-2025-40604 | SKIP | HIGH | 该漏洞描述的是 SonicWall Email Security 设备在加载 root filesystem 镜像时未验证签名，攻击者需要拥有 VMDK 或 datastore 级别的访问权限才能利用。这是一个本地/基础设施层面的完整性校验缺陷，不涉及任何 HTTP 请求侧的可检测特征（无特定 URI、参数、请求体或头部指纹），且无 PoC 片段可供参考，无法构造 WAF 规则。 |
| CVE-2026-139968 | SKIP | HIGH | The provided materials only describe CVE-2026-139968 as a 'code injection vulnerability' allowing 'arbitrary Perl code' execution in Movable Type, and reference external PoC/scanner repositories. No a |
| CVE-2026-152654 | SKIP | MEDIUM | The CVE description and PoC references confirm an authentication bypass in the SonicWall SMA1000 management console REST API, but no concrete request-side indicators (specific URI path, payload patter |
| CVE-2026-155261 | SKIP | HIGH | CVE描述仅说明Rocket Terminal Emulator Web Edition存在缺失认证导致可通过WebSocket建立TCP代理连接，但未提供具体端点路径、WebSocket握手特征或任何PoC片段。无法确定请求侧可检测的指纹特征，不能编写可靠规则。 |
| CVE-2026-160777 | RULE | HIGH | CVE description explicitly states that setting query parameters _isimport and _importtype to 'slack' on the /api/Tickets endpoint triggers the authentication bypass. These are highly specific, non-sta |
| CVE-2026-160954 | SKIP | MEDIUM | The vulnerability is SQL injection via an unescaped session key in the SOGo session cookie (SOGoSessionX). While the attack vector is clear (crafted cookie value), the PoC/evidence snippets contain on |
| CVE-2026-160960 | RULE | MEDIUM | CVE describes path traversal via the translation_id URL segment in a delete checkpoint API endpoint. The fix commit message confirms the issue is an unchecked job id being turned into a filesystem pat |

> 草稿仅写入 report/llm/2026-12-29/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
