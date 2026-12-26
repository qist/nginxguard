# LLM 旁路转换报告 2026-12-26

模型: `kilo-auto/free` | 本轮处理 8 条 | 当日累计 42 条 | 当日草稿 1 条 | 队列剩余 48 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2022-51037 | SKIP | HIGH | CVE-2022-51037 是 node-fetch 客户端库在处理服务器返回的重定向响应（Location 头/链式重定向）时的未捕获异常漏洞，利用需要攻击者控制外部服务器或重定向目标，材料未提供任何入站 HTTP 请求的 URI、参数、Body 或请求头特征，且明确标注 PoC 未采集到，无法锚定具体请求侧特征，故不得猜测生成规则。 |
| CVE-2023-54429 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-159341 | SKIP | LOW | 材料仅指出 project_file.php 的 ID 参数可被操纵导致 SQL 注入，但未提供具体 PoC 载荷或请求侧高特异性指纹，无法在不猜测的情况下制定 WAF 规则。 |
| CVE-2026-159342 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-159345 | SKIP | MEDIUM | 材料仅指出 PENTAMIS MIS-Final-Project 的 calender_functions.php 中 addEvent 函数的 title/date/from/id 参数可导致 SQL 注入且为 POST 请求，但未提供具体请求路径、参数位于 args 还是 body，以及可用于指纹匹配的恶意 payload 样本，无法在不猜测端点或注入特征的情况下编写高特异性 WAF 规则。 |
| CVE-2026-159350 | SKIP | LOW | 材料仅指出 ImageCMS <=4.12.1 的 application/third_party/filemanager/config/config.php 中 akey 参数存在缺失认证问题，但未给出具体请求 URI、akey 所在位置（query/body/cookie/header）、触发取值或实际 PoC 报文；提供的引用片段多为 GitHub 页面导航文本，不含可用于规则的请求侧特征， |
| CVE-2026-159353 | SKIP | HIGH | 材料仅指出 profileStudentProcess.php 的 stdName 参数存在 SQL 注入，但未提供具体请求方法、参数位置（查询串或 body）、完整 URL 路径及任何 PoC payload 指纹，无法编写高特异请求侧规则，禁止猜测 SQL 注入载荷。 |
| CVE-2026-159358 | SKIP | HIGH | 材料仅说明 ExpressLRS-Configurator <=1.8.3 的 AmazonS3 Handler 存在 SSRF，且受影响函数为 unknown，未提供具体请求路径、参数名、参数值或可用的 PoC 请求样本；提交 caad3818 仅为 add-auth 合并，issue/PR 片段也未暴露请求侧特征。无法锚定具体端点或高特异 payload 指纹，任何规则均属猜测，因此跳过。 |
| CVE-2026-159359 | SKIP | LOW | PoC/证据片段未采集到，仅凭 CVE 描述无法确定请求侧特征（如具体参数名、SSRF 目标参数、URL 编码 payload 等），无法构建高特异性 WAF 规则，禁止猜测。 |
| CVE-2026-159363 | SKIP | LOW | 材料仅提供 CVE 描述和受影响函数/文件，未提供 PoC 或具体请求侧特征（URI、参数、Payload 等），无法锚定具体端点或高特异 payload 指纹，禁止猜测，故输出 SKIP。 |
| CVE-2026-159364 | SKIP | LOW | 材料仅提供函数名 n1_n2_message_transfer、文件路径和参数名 bcEmptyAreaList，未提供具体 HTTP 请求特征（URI 端点、方法、参数位置、Payload 格式），且 PoC/证据片段未采集到，无法锚定请求侧特征，禁止猜测。 |
| CVE-2026-159543 | SKIP | HIGH | The CVE description states the vulnerability is in 'some unknown functionality' of the anweb component causing uncontrolled recursion via JSON-RPC. The provided PoC evidence is only a GitHub repositor |
| CVE-2026-159545 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-159624 | SKIP | LOW | 材料不足以确定 NginxGuard WAF 规则的请求侧特征。CVE 描述涉及 SIP 协议和 SHA-512 摘要响应，但 NginxGuard 规则针对 HTTP/HTTPS 请求，且无法直接映射 SIP Digest 认证头的具体结构。PoC 片段指向 Kamailio 源码行号，而非 HTTP 请求特征。 |
| CVE-2026-159625 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-159626 | SKIP | HIGH | CVE-2026-159626 是 HAProxy TLS 层在 do-ocsp-request 期间处理客户端证书 oversized serialNumber 时的堆缓冲区溢出（ssl_ocsp_create_request_details()），发生在 TLS 握手/OCSP 请求构造阶段，不暴露于 HTTP 请求的 uri/args/body/header/cookie/method/co |
| CVE-2026-159630 | SKIP | LOW | 材料不足以确定 NginxGuard WAF 规则所需的请求侧特征。CVE-2026-159630 描述的是 libp2p DHT 协议层面的内存耗尽漏洞，涉及 protobuf 消息解码和 unbounded repeated fields，与 Web 服务器的 HTTP/HTTPS 请求处理无直接对应关系。无法提取可映射到 URI、参数、Header、Body 等 NginxGuard 支持的 |
| CVE-2026-159631 | SKIP | HIGH | 该漏洞为本地检查点文件反序列化：torch.load() 在 --model_path 指定的 pickle 文件上以 weights_only=False 加载，攻击载荷是恶意 checkpoint 文件而非 HTTP 请求特征；材料中未提供 PoC，也无法从 URI/args/body/header/cookie 中锚定请求侧特征，强制编写规则将属于猜测。 |
| CVE-2026-159632 | SKIP | HIGH | 材料仅描述服务器端 httpRequest()/sendHop() 对 literal-IP redirect 跳过校验，并未提供可用于 WAF 的入侵请求端点、参数名、请求体结构或高特异 payload 指纹；PoC 片段仅为 GitHub 页面导航 HTML 与提交元数据，不含实际攻击请求，无法锚定具体端点，禁止猜测。 |
| CVE-2026-159645 | SKIP | HIGH | The vulnerability is a server-side information disclosure flaw in Huginn's WebhookAgent that copies Cookie/Authorization headers into event payloads. The attack requires an authenticated attacker to f |
| CVE-2026-159646 | SKIP | HIGH | 给定材料仅包含漏洞文字描述与 GitHub 文件/提交引用，未提供可触发 LiquidInterpolatable#valid? 绕过的具体 HTTP 请求端点、查询参数、Body 内容或 Payload 指纹（例如 PushbulletAgent#create_device 对应的回调路径及触发 Liquid 错误的参数），无法锚定具体端点或高特异请求特征，且禁止猜测，故无法生成 WAF 规则。 |
| CVE-2026-159657 | SKIP | LOW | 材料不足以确定请求侧特征。CVE 描述仅提及 'manipulation of the argument Event leads to uncaught exception'，未提供参数位置 (uri/args/body/header/cookie)、参数类型、攻击载荷细节或正则特征。PoC 片段缺失，无法锚定具体端点或高特异 payload 指纹。 |
| CVE-2026-159660 | SKIP | LOW | 给定材料仅说明 COROS APEX 2 Pro 至 3.1808.0 的 Bluetooth Low Energy File-Transfer Protocol Handler 存在因传输偏移未限制导致的越界写入/认证绕过，未提供任何 HTTP 请求侧特征（无具体 URI、参数名、Body 或 Header 指纹），无法锚定具体端点或高特异 payload，不得猜测构造规则，因此跳过。 |
| CVE-2026-159661 | SKIP | LOW | 材料仅说明 COROS APEX 2 Pro 蓝牙命令处理组件存在栈溢出，未提供 HTTP 请求路径、查询参数、请求体载荷或可用于 Nginx WAF 匹配的端点/指纹；PoC 片段为网站导航文本，不含攻击请求细节，无法锚定具体端点或高特异 payload，故不构建规则。 |
| CVE-2026-159689 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-159689 描述的是授权绕过漏洞，攻击者可作为已认证编辑者向 actions 端点发送任意工作流调用。但提供的材料中未包含具体的请求路径、参数结构、Body 格式或 Header 字段等技术细节。缺少这些特征，无法构建锚定具体端点或高特异 payload 指纹的 WAF 规则。 |
| CVE-2026-159691 | SKIP | LOW | 材料仅包含 CVE 文字描述和参考链接，未提供 PoC 或具体请求侧特征（如 URI 路径、HTTP 方法、查询参数、请求体或头部指纹），无法锚定具体端点或高特异 payload 指纹，不得猜测生成 WAF 规则。 |
| CVE-2026-159698 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-159698 描述的是后端业务逻辑漏洞（订单总额与项目数量不同步），未提供具体的攻击请求路径、参数、Body 或 Payload 格式。仅知存在 payment method 切换与 order total 篡改的业务流程，缺乏可供 WAF 规则锚定的技术细节（如 URI、参数名、Payload 结构）。 |
| CVE-2026-159700 | SKIP | HIGH | This is a stored XSS vulnerability where the attack payload is injected via a customer registration form (name field) and later rendered unescaped in admin table widgets. The provided PoC and referenc |
| CVE-2026-159701 | SKIP | HIGH | No PoC or evidence snippet was collected. While the description mentions PATCH to /api/reviews/{id} with nested customer/location objects, the exact JSON body structure (field names, nesting depth, pa |
| CVE-2026-159702 | RULE | HIGH | TastyIgniter 员工账户表单批量赋值提权 (CVSS 8.8): POST /admin/users/account 顶层注入 super_user=1/true; 正则加边界避免 super_user=10/not_super_user 误报 |
| CVE-2026-160020 | SKIP | HIGH | 材料仅描述 ai-jail 沙箱中 --protect-git-metadata 的本地文件系统/进程逃逸特征（.git/commondir、worktree .git 指针、core.fsmonitor 等），未提供任何 HTTP 请求侧 PoC 或可锚定的 URI/args/body/header 特征，无法生成 WAF 规则。 |
| CVE-2026-160021 | SKIP | MEDIUM | This is an authorization bypass (IDOR) vulnerability in Taskosaur's JiraSyncService where jiraIssueId values are matched globally across tenants. The attack requires an authenticated user to first con |
| CVE-2026-160022 | SKIP | HIGH | 仅凭 CVE 文字描述，未采集到 PoC/证据片段，且未提供具体请求端点、参数名、参数值或请求体/负载指纹，无法锚定高特异性请求侧特征，按要求禁止猜测，故输出 SKIP。 |
| CVE-2026-160024 | SKIP | HIGH | Websoft9 apphub 缺失 API Key 校验 (CVSS 8.8): 攻击前提为容器内网横向, 合法管理面同样调用 /api/integrations/ 等路由, 边缘 WAF 按前缀拦截会误伤正常管理流量 |
| CVE-2026-160086 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://ai-gateway.kilo.ai/api/v1: LLM 响应内容为空: {"id":"01a2b431-2be1-7598-b9f5-74 |
| CVE-2026-160131 | SKIP | HIGH | This is a server-side Node.js library vulnerability (OS command injection in convertWordFiles() via unquoted outputDir/extOutput passed to execSync()). The vulnerability is in the library's internal f |
| CVE-2026-160190 | SKIP | LOW | 材料仅提供漏洞类型（缺少关键功能身份验证导致身份绕过）和影响版本（before 2027.01.02），未提供具体端点、请求参数、Payload 或 PoC 片段，无法锚定请求侧特征，必须输出 SKIP。 |
| CVE-2026-160191 | SKIP | HIGH | CVE描述仅提及PruvaSoft Apinizer API GW中存在硬编码加密密钥导致认证绕过，但未提供PoC片段，无法确定具体的请求侧特征（如特定端点路径、特定header值、特定payload格式等）。硬编码密钥漏洞的利用方式未知，无法构造可靠的WAF规则。 |
| CVE-2026-160205 | SKIP | HIGH | The vulnerability is a code injection via Gradio's advanced script panel passed to exec(). The provided reference materials are GitHub page navigation boilerplate and do not contain actual source code |
| CVE-2026-160222 | SKIP | MEDIUM | The CVE describes eval injection via get_timedelta() through from/to query parameters on the HTTP export data endpoint and PNG plot theme parameter. However, the provided PoC/reference snippets contai |
| CVE-2026-160227 | SKIP | HIGH | 给定材料仅指出漏洞存在于 application/controllers/user.php 的 resetPassword() 动作，且攻击者可在知道账号邮箱的情况下暴力破解弱 TOTP 重置码；但材料未提供具体请求路径（URI）、参数名（如 email、code）、HTTP 方法、内容类型或请求体格式，所列 GitHub 引用片段也未展示实际代码或 HTTP 请求示例。无法锚定具体端点或高特异性 |
| CVE-2026-160235 | SKIP | HIGH | 材料仅提供受影响路径前缀 /ycode/api/* 及认证绕过描述，PoC 片段为 GitHub 页面占位符，未包含实际 proxy.ts 代码、具体 API 端点、触发绕过的请求载荷、头部或参数特征，也无法从请求侧区分合法认证请求与绕过请求；不足以锚定高特异指纹或构造满足 normal 不命中的规则。 |

> 草稿仅写入 report/llm/2026-12-26/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
