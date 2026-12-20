# LLM 旁路转换报告 2026-12-20

模型: `openai/gpt-4o-mini` | 本轮处理 8 条 | 当日累计 32 条 | 当日草稿 2 条 | 队列剩余 14 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2023-27316 | SKIP | HIGH | 材料仅说明已认证的 SnapCenter Server 用户可能提升为远程系统管理员，未提供 PoC、请求路径、参数名、Body 内容、Header/Cookie 特征或具体易受攻击端点，无法确定任何请求侧高特异指纹；按要求不得猜测。 |
| CVE-2023-7260 | SKIP | HIGH | 材料仅说明 OpenText CX-E Voice 存在路径遍历漏洞，未提供具体端点、参数名、路径遍历 payload 或请求侧特征。无法在不猜测的情况下构造高特异性的规则及 attack/normal 测试请求。 |
| CVE-2023-7299 | SKIP | HIGH | 材料仅给出端点 /dataSet/resolveSql 和参数名 sql，未提供 HTTP 方法、参数编码形式或具体注入 payload；参考 issue 标题又称其为 FreeMarker 模板注入，与 NVD 的 SQL 注入描述冲突。无法在不猜测的情况下构造高特异、可区分正常请求的请求侧规则。 |
| CVE-2025-13786 | SKIP | HIGH | 材料仅说明 /index.php 中的 fetch 函数会处理参数 content，并导致代码注入，但未提供可用的 PoC 请求，缺少以下关键请求侧特征：content 是通过 GET 查询参数还是 POST 请求体传入、参数名是否确为 content、payload 语法与编码形式、触发条件等。仅凭 /index.php 和通用参数名 content 无法构造高特异性的请求侧规则；若猜测 met |
| CVE-2025-13787 | SKIP | HIGH | 现有材料只说明漏洞位于 ZenTao 的 file::delete（file/control.php）并涉及 fileID 参数，但未提供具体 HTTP 路径、请求方法、参数传递方式或可由此构造的高特异 payload 指纹，且明确注明未找到 PoC。无法在不猜测的情况下锚定具体端点或编写可靠规则。 |
| CVE-2025-13788 | RULE | MEDIUM | CVE 明确给出受影响端点 /tools/upgradeattribute.php 与注入参数 gblOrgID，但未公开具体 PoC payload；规则将端点、参数名与 SQL 注入元字符/关键字指纹组合，避免仅按路径或方法泛化拦截，normal 使用纯数字参数值不命中。 |
| CVE-2025-13790 | SKIP | HIGH | 给定材料仅说明 Scada-LTS 存在 CSRF，且提供的参考链接内容被截断，未展示具体的请求端点、参数或高特异载荷指纹；仅凭 method 或 content_type 无法构造合规规则，也无法确定攻击请求与正常请求的区分特征，因此跳过。 |
| CVE-2025-13797 | SKIP | HIGH | 材料仅披露了受影响的端点 /send_order.cgi 与参数名 del_swifimac，并说明该参数存在命令注入；但没有给出 PoC 载荷、注入字符、参数位置（查询串或请求体）或编码形式。若仅凭参数名或自行猜测 shell 元字符来建立规则，会误拦正常参数，并且不符合“仅依据给定材料、必须锚定高特异 payload 指纹”的要求。 |
| CVE-2025-13799 | SKIP | LOW | 材料只说明了端点 /send_order.cgi、函数 ap_macfilter_del 和参数名 mac，没有采集到 PoC 或请求样例，因此无法确定 mac 是出现在查询串还是请求体中，也无法确定注入 payload 的具体编码形态。如果只按端点或参数名拦截，会误伤正常请求，并违反“必须锚定高特异指纹”的要求，所以不生成规则。 |
| CVE-2025-13800 | SKIP | HIGH | 材料仅说明了受影响端点 /send_order.cgi、函数 set_mesh_disconnect 和参数 mac，但没有采集到 PoC，也未说明 mac 参数位于查询串还是请求体、命令注入的具体分隔符或编码形式，因此无法构造出可验证且不会误报的请求侧规则。 |
| CVE-2025-13808 | SKIP | LOW | 材料仅说明 orion-ops UserController.update 的 ID 参数存在越权( improper authorization )，但未给出可确定的请求侧特征：没有 HTTP 方法、没有 update 端点路径、没有参数名/参数位置( query 还是 body )、没有 PoC 请求原文或响应。参考链接抓取内容为 GitHub 页面框架与文件元信息，正文(58 行/2.87  |
| CVE-2025-13810 | SKIP | HIGH | 给定材料只指出漏洞位于 KaptchaController.java 的 renderPicture 函数且类型为路径遍历，但没有提供具体的请求端点、参数名、PoC 请求或可识别的 payload 特征；参考链接片段也只包含 GitHub 页面框架，未包含实际 PoC 内容。因此材料不足以确定请求侧可锚定的端点或高特异指纹，不能可靠构造规则。 |
| CVE-2025-13811 | SKIP | HIGH | 材料仅说明 PageFactory.java 中的 sort 参数可导致 SQL 注入，未给出具体请求端点、sort 参数所在位置（查询串/请求体）、参数格式或 PoC payload，无法确定高特异的请求侧特征，且不得猜测，因此跳过。 |
| CVE-2025-13813 | SKIP | HIGH | 材料仅说明 Mogu Blog v2 的 /storage/ 存储管理端点存在缺失授权（missing authorization），但未给出任何具体 HTTP 请求样本：没有 PoC 请求行、方法、精确路径/文件名、参数或请求体指纹。引用的 GitHub report.md 片段在抓取时被截断，仅含页面导航与元数据，未包含可用的 proof-of-concept 请求。缺失授权类漏洞的请求在语法 |
| CVE-2025-13814 | RULE | MEDIUM | The CVE identifies the exact endpoint /file/uploadPicsByUrl and states that uploadPictureByUrl causes SSRF via a remotely supplied URL. The rule anchors that endpoint and blocks requests whose raw que |
| CVE-2025-13815 | SKIP | HIGH | 材料仅说明漏洞位于 /file/pictures、参数名为 filedatas，且 PoC 片段未包含具体 HTTP 请求、方法、请求体格式或利用载荷。无法在不猜测的情况下确定 filedatas 出现在查询串、表单、multipart 还是 JSON 中，也无法构造可验证的 attack 请求。 |
| CVE-2025-13816 | SKIP | HIGH | 材料仅披露了受影响的端点 /networkDisk/unzipFile 和参数名 fileUrl，未给出可用的 HTTP 请求方法、参数所在位置（query/body/JSON）、fileUrl 的具体路径穿越 payload 或编码形态。参考的 PoC 页面在 proof-of-concept 之前被截断，且 trickest 页面显示未找到具体 PoC。因此无法在不猜测的前提下构造既命中攻击又 |
| CVE-2025-13836 | SKIP | HIGH | 该 CVE 属于客户端侧缺陷：当 Python http.client 读取 HTTP 响应且未指定读取量时，它默认按 Content-Length 读取。恶意的服务器通过返回极大的 Content-Length，就能让客户端把大量数据读入内存，从而造成 OOM 或 DoS。攻击者位于服务端（恶意服务器），受害方是发起请求的客户端；整个触发过程发生在响应侧，与请求的 URI、args、body、h |
| CVE-2025-13845 | SKIP | HIGH | CVE-2025-13845 描述的是终端用户将恶意 SSD 项目文件导入 Rapsody 桌面软件时触发的 CWE-416 Use-After-Free UAF，并可能导致远程代码执行。整个利用过程发生在本地文件导入这一客户端环节，没有提供任何 HTTP 请求侧特征，也没有 PoC 片段可用。因此，材料不足以构造锚定具体端点的请求侧规则；按照约束，必须输出 SKIP。 |
| CVE-2025-13872 | SKIP | HIGH | 材料仅说明漏洞位于 survey-import 功能，且可通过构造导入请求触发盲 SSRF；未提供具体端点路径、请求参数名、导入格式或可用于识别的请求侧 payload 指纹。参考的 changelog 片段也未包含 SSRF 修复细节，因此不足以构造满足端点锚定要求的规则。 |
| CVE-2026-102575 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-107374 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-108370 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-118130 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-125930 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-125931 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-127465 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-127586 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-137830 | SKIP | HIGH | 材料仅说明固件更新接口无需认证，未给出任何具体端点路径、请求方法、参数名或 payload 指纹（PoC 片段只有影响描述和版本范围）。因此无法锚定具体端点或高特异特征，按规则必须输出 SKIP，不能猜测 URI 或请求体格式。 |
| CVE-2026-143944 | SKIP | HIGH | The provided advisory describes a firmware authenticity flaw and its impact, but gives no HTTP request-side details: no firmware update endpoint, upload protocol, parameter names, or payload fingerpri |
| CVE-2026-145708 | SKIP | HIGH | 材料仅有 Microsoft QUIC 越界写导致拒绝服务的笼统描述，未采集到 PoC/证据片段，无法确定具体端点、参数或高特异 payload 指纹；QUIC 属传输层协议，请求侧特征也无从锚定，按规则要求不得猜测。 |
| CVE-2026-4878 | SKIP | HIGH | CVE-2026-4878 是 libcap 中 cap_set_file() 的本地 TOCTOU 竞态条件（本地提权），依赖本地文件系统写入权限与竞态时序，不涉及 HTTP 请求路径、查询串、请求体、头部或 Cookie 等任何请求侧特征，无法用 NginxGuard combo 规则在请求层检测。 |

> 草稿仅写入 report/llm/2026-12-20/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
