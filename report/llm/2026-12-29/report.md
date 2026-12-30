# LLM 旁路转换报告 2026-12-29

模型: `openai-fast` | 本轮处理 8 条 | 当日累计 16 条 | 当日草稿 3 条 | 队列剩余 94 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2019-0813 | SKIP | LOW | CVE-2019-0813 是 Windows Admin Center 服务器端权限提升漏洞，与 Web 服务器前端请求特征无关。PoC 证据片段缺失，仅凭描述无法确定请求侧特征 (uri/args/header/body)，必须输出 SKIP。 |
| CVE-2020-15175 | RULE | MEDIUM | The CVE targets the pluginimage.send.php endpoint in GLPI < 9.5.2 where crafted parameters are used to delete the .htaccess file for the files directory. The endpoint path is a specific, high-specific |
| CVE-2022-37454 | SKIP | HIGH | CVE-2022-37454 is a vulnerability in the Keccak XKCP SHA-3 reference C library implementation (sponge function interface). It is a library-level integer/buffer overflow triggered by specific internal  |
| CVE-2025-40604 | SKIP | HIGH | 该漏洞描述的是 SonicWall Email Security 设备在加载 root filesystem 镜像时未验证签名，攻击者需要拥有 VMDK 或 datastore 级别的访问权限才能利用。这是一个本地/基础设施层面的完整性校验缺陷，不涉及任何 HTTP 请求侧的可检测特征（无特定 URI、参数、请求体或头部指纹），且无 PoC 片段可供参考，无法构造 WAF 规则。 |
| CVE-2026-139968 | SKIP | HIGH | The provided materials only describe CVE-2026-139968 as a 'code injection vulnerability' allowing 'arbitrary Perl code' execution in Movable Type, and reference external PoC/scanner repositories. No a |
| CVE-2026-149358 | SKIP | HIGH | 该漏洞为使用弱凭据/可预测凭据访问内置特权账户的问题，属于认证层面的缺陷，不涉及特定请求侧payload特征。无PoC片段，无法确定具体的URI端点、请求参数或请求体中的攻击指纹。仅凭描述无法构造精确的WAF规则。 |
| CVE-2026-152654 | SKIP | MEDIUM | The CVE description and PoC references confirm an authentication bypass in the SonicWall SMA1000 management console REST API, but no concrete request-side indicators (specific URI path, payload patter |
| CVE-2026-155261 | SKIP | HIGH | CVE描述仅说明Rocket Terminal Emulator Web Edition存在缺失认证导致可通过WebSocket建立TCP代理连接，但未提供具体端点路径、WebSocket握手特征或任何PoC片段。无法确定请求侧可检测的指纹特征，不能编写可靠规则。 |
| CVE-2026-160777 | RULE | HIGH | CVE description explicitly states that setting query parameters _isimport and _importtype to 'slack' on the /api/Tickets endpoint triggers the authentication bypass. These are highly specific, non-sta |
| CVE-2026-160954 | SKIP | MEDIUM | The vulnerability is SQL injection via an unescaped session key in the SOGo session cookie (SOGoSessionX). While the attack vector is clear (crafted cookie value), the PoC/evidence snippets contain on |
| CVE-2026-160960 | RULE | MEDIUM | CVE describes path traversal via the translation_id URL segment in a delete checkpoint API endpoint. The fix commit message confirms the issue is an unchecked job id being turned into a filesystem pat |
| CVE-2026-161211 | SKIP | MEDIUM | The vulnerability involves supplying a malicious Schematron schema to the nu.validator checker web service. While the attack vector is clear (malicious schema in request body), the available materials |
| CVE-2026-161356 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://text.pollinations.ai/openai: HTTP Error 402: Payment Required / https://ai-gateway.kilo.ai/api/v1: HTTP Error 422: Unprocessable Entity / https://api.free.ai/v1: HTTP Error 429: Too Many Reque |
| CVE-2026-161499 | SKIP | LOW | The provided material only describes a backend function and argument name, but does not identify the HTTP endpoint, request method, parameter transport, or payload format needed for a WAF rule. |
| CVE-2026-161571 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://ai-gateway.kilo.ai/api/v1: HTTP Error 422: Unprocessable Entity / https://api.free.ai/v1: HTTP Error 429: Too Many Requests / https://opencode.ai/inference/openai/v1: HTTP Error 429: Too Many  |
| CVE-2026-52728 | SKIP | HIGH | The vulnerability is a code injection via PHP locale-file generation when a custom object type is renamed. The PoC and commit references do not reveal the specific HTTP endpoint, request parameters, o |

> 草稿仅写入 report/llm/2026-12-29/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
