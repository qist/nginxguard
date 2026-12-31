# LLM 旁路转换报告 2026-12-31

模型: `kilo-auto/free` | 本轮处理 8 条 | 当日累计 101 条 | 当日草稿 7 条 | 队列剩余 93 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2018-8476 | SKIP | HIGH | The material provides only a general description of a TFTP server memory-handling RCE and no PoC or request-side features, so no specific endpoint or payload fingerprint can be anchored. |
| CVE-2018-8582 | SKIP | HIGH | CVE-2018-8582 是 Microsoft Outlook 客户端解析 .rwz 规则导出文件的远程代码执行漏洞，利用依赖用户打开特制邮件并手动导入附件，不存在基于 HTTP 请求(uri/args/body/header/cookie)的 Web 攻击侧特征；材料中未采集到任何 PoC 或请求片段，无法锚定具体端点或高特异 payload 指纹，不得猜测生成规则。 |
| CVE-2018-8609 | SKIP | LOW | 仅凭 CVE 描述，未采集到 PoC 或具体请求侧特征（受影响 URI、参数、Payload 指纹），无法锚定具体端点或高特异性请求特征，不得猜测，故输出 SKIP。 |
| CVE-2021-21480 | SKIP | LOW | The provided material only describes the vulnerability at a high level and does not identify a concrete request endpoint, parameter, or payload fingerprint needed to build a safe WAF rule. |
| CVE-2022-25890 | SKIP | LOW | 材料仅提供 wifey 包 connect() 函数命令注入的泛化描述，未提供 PoC 或具体请求侧特征（URI、参数、payload 等），无法锚定具体端点或高特异指纹，禁止猜测，故输出 SKIP。 |
| CVE-2022-51038 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://ai-gateway.kilo.ai/api/v1: LLM 响应内容为空: {"id":"01a2ce50-e22f-730d-ad51-b59a5f9ab187","object":"chat.completi / https://api.free.ai/v1: HTTP Error 429: Too Many Requests / https://opencode.ai/in |
| CVE-2023-26114 | SKIP | LOW | The provided material only states that code-server before 4.10.1 lacks Origin validation during WebSocket handshakes; it does not identify a concrete endpoint, path, or request-side payload fingerprin |
| CVE-2024-3596 | SKIP | HIGH | CVE-2024-3596 是 RADIUS 协议（RFC 2865）中 MD5 Response Authenticator 的选前缀碰撞伪造漏洞，属于网络/传输层协议问题，而非 HTTP 应用层请求；材料未提供任何可被 NginxGuard 检测的 HTTP 请求侧特征（URI、查询参数、请求体、头部指纹），且 PoC 片段明确未采集，无法锚定具体端点或高特异 payload，故不得猜测生成规 |
| CVE-2026-139920 | SKIP | HIGH | 仅凭 CVE 描述无法确定请求侧特征（无具体端点、参数或 payload 指纹），且 PoC 片段未采集到，禁止猜测。 |
| CVE-2026-157713 | SKIP | HIGH | The material describes a Linux kernel VLAN/MACsec offload bug and explicitly states it was not triggered and requires specific NIC/hardware conditions. No HTTP request-side characteristics such as URI |
| CVE-2026-157721 | SKIP | HIGH | 该 CVE 为 Linux 内核 octeontx2-af 网络驱动中的 ntuple 插槽规则匹配缺陷，属于内核 RX 包转发逻辑问题，不涉及 HTTP 请求、URI、查询参数、请求体或 Web 端点，材料中未提供任何请求侧特征，无法为 Nginx WAF 构造基于 HTTP 的拦截规则。 |
| CVE-2026-157741 | SKIP | HIGH | This is a Linux kernel XDP zero-copy skb sizing vulnerability (memory corruption in xdp_build_skb_from_zc). It is triggered by network packet processing at the kernel level via AF_XDP page-pool on spe |
| CVE-2026-157755 | SKIP | HIGH | CVE-2026-157755 是 Linux 内核 KVM/s390 vsie 模块的虚拟化内存管理漏洞（shadow gmaps 与 memslot 删除/移动后的悬空主机帧访问），不涉及 HTTP 应用层请求；材料中无 Web 端点、无请求参数/体/头特征、无 PoC，无法锚定请求侧特征，禁止猜测。 |
| CVE-2026-157765 | SKIP | HIGH | CVE-2026-157765 是 Linux 内核 KVM arm64 嵌套虚拟化中的 VMID 处理缺陷，属于内核态虚拟化问题，材料中未提供任何 HTTP 请求侧特征或 PoC，无法锚定 URI/args/body/header 等 WAF 可检测条件，故不得猜测构造规则。 |
| CVE-2026-157805 | SKIP | HIGH | CVE-2026-157805 是 Linux 内核 vdpa/mlx5 驱动中的 KLM 计数整数溢出漏洞，涉及 vhost-vDPA、QEMU、virtio-IOMMU 等内核/虚拟化组件，材料中明确未采集到 PoC，且未描述任何可通过 HTTP 请求（uri/args/body/header/cookie）观测到的端点或 payload 指纹，无法编写 WAF 规则，禁止猜测。 |
| CVE-2026-157839 | SKIP | HIGH | This is a Linux kernel TCP receive-path type confusion vulnerability, not an HTTP application-layer request pattern that can be anchored to a specific endpoint or payload fingerprint in NginxGuard. |
| CVE-2026-157840 | SKIP | HIGH | This is a Linux kernel vulnerability in ICMP error handling (tcp_v4_err/udp_err) for IPv6 sockets. The attack vector involves crafting malicious ICMP error packets at the network/transport layer, not  |
| CVE-2026-160618 | SKIP | HIGH | CVE 描述仅说明 PaperCut MF 存在外部控制文件名/路径漏洞，允许特权攻击者写入任意位置，但未提供 PoC 或任何请求侧特征（无具体端点、参数名、payload 指纹）。无法确定可锚定的 URI、查询参数或请求体特征，不满足规则生成条件。 |
| CVE-2026-160777 | RULE | HIGH | CVE description explicitly identifies the /api/Tickets endpoint and the specific query parameters _isimport and _importtype=slack as the authentication bypass mechanism. These are highly specific indi |
| CVE-2026-160778 | SKIP | LOW | The description identifies the vulnerable anonymous endpoint but does not provide the request parameter names, negative-feedback trigger, or additional action payload needed to distinguish malicious r |
| CVE-2026-160789 | SKIP | HIGH | The provided material contains only a library-level vulnerability description and explicitly no PoC/request sample. It does not identify an HTTP endpoint, method, parameter, encoding form, or surround |
| CVE-2026-160797 | RULE | MEDIUM | The description identifies the vulnerable REST endpoint and the dangerous capability strings that must appear in the stored settings payload, so a request-side rule can anchor on the endpoint plus web |
| CVE-2026-161347 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-161347 描述了 Plain_Controller::getUserInfo() 中 SQL 注入漏洞，但仅提供了漏洞位置和后果（通过 user_token 参数注入 SQL），未提供具体的攻击 payload、查询参数名称格式或请求结构。缺少 PoC 片段或代码上下文，无法确定 user_token 的传递方式（是 query string、pos |
| CVE-2026-161356 | RULE | MEDIUM | The CVE describes an unauthenticated POST /login authentication bypass when a valid username is supplied without a password. The rule anchors on the /login endpoint, POST method, a username=admin body |
| CVE-2026-161531 | SKIP | HIGH | CVE描述仅提及HNAP handler的认证绕过，但未提供PoC或具体请求侧特征（如特定URI路径、请求头、payload格式等）。HNAP协议虽通常使用/HNAP1/路径，但无法确定该漏洞的具体触发端点、所需请求结构或绕过特征，材料不足以构建可靠规则。 |
| CVE-2026-161538 | SKIP | HIGH | CVE描述仅提及Star Micronics TSP100设备的Telnet服务/Web管理接口存在硬编码凭据问题，但未提供PoC片段，无法确定具体的HTTP请求侧特征（如特定URL路径、请求参数、请求体格式等）。硬编码凭据攻击通常涉及特定登录端点和凭据格式，但材料不足以确定这些请求侧特征，因此必须输出SKIP。 |
| CVE-2026-161571 | SKIP | LOW | 材料仅指出受影响端点为 /api/users/modifypassword 及漏洞逻辑，但未提供 otpIsValid 实际代码、请求参数名、Body 结构、HTTP 方法或可复现的攻击请求样本，无法确定用于区分攻击请求与合法密码重置请求的请求侧特征，禁止猜测构造规则。 |
| CVE-2026-161581 | SKIP | HIGH | CVE描述仅提及uhttpdSetPassword函数中Password参数导致授权不当，但未提供PoC或请求侧特征。无法确定具体的请求路径、HTTP方法、参数编码方式等关键信息，不满足生成规则所需的请求侧特征要求。 |
| CVE-2026-161597 | SKIP | HIGH | This is a Linux kernel gpio driver vulnerability involving out-of-bounds writes in grgpio_probe(); it has no HTTP request-side feature or web endpoint that an Nginx WAF rule can anchor on. |
| CVE-2026-161599 | SKIP | HIGH | CVE-2026-161599 is a Linux kernel GPIO driver vulnerability (davinci_gpio_probe) with no HTTP request-side feature; NginxGuard WAF cannot detect it via HTTP requests. |
| CVE-2026-161612 | SKIP | HIGH | 该漏洞是 Linux 内核 Hyper-V util 驱动的传输层 teardown 空指针/重复释放问题，描述中没有 HTTP 请求、端点、参数或 payload 特征，无法构造 WAF 请求规则。 |
| CVE-2026-161637 | SKIP | HIGH | CVE-2026-161637 is a Linux kernel gpiolib vulnerability triggered by device-tree parsing (#gpio-cells property), not an HTTP/web request surface. No request-side feature can be determined from the des |
| CVE-2026-161656 | SKIP | HIGH | This is a Linux kernel networking vulnerability in skb_segment_list() involving tunnel/GRO packet processing, not an HTTP application request. No HTTP endpoint or request-side payload fingerprint is a |
| CVE-2026-162000 | RULE | MEDIUM | The advisory identifies two specific unprotected endpoints, /api/command-executor and /api/log-watcher, and states they should be protected by express-basic-auth. A request-side mitigation is to block |
| CVE-2026-162003 | REJECT | LOW | decision 非法: '' |
| CVE-2026-162051 | SKIP | LOW | Only the CVE description is available; no PoC or exact HTTP request format (endpoint path, body schema, or encoding) is provided, so a request-side WAF rule cannot be anchored without guessing. |
| CVE-2026-162056 | SKIP | LOW | PoC/证据片段未采集到，仅凭文字描述无法确定 keyword/path 参数的具体取值格式、shell 元字符的字面或 URL 编码形式以及完整的请求参数组合，不足以编写高特异性请求侧 WAF 规则，避免猜测导致误报或漏报。 |
| CVE-2026-162059 | SKIP | LOW | 仅提供 CVE 描述，未给出可确定的 HTTP 端点、请求参数、请求体格式或 PoC；无法安全构造锚定具体请求特征的 WAF 规则，避免猜测。 |
| CVE-2026-162062 | SKIP | LOW | 材料不足以确定请求侧特征。CVE 描述仅提及 'forging the HTTP Host header' 和 'submit the admin forgot-password form with a victim's email'，但未提供具体的 PoC 请求细节（如目标端点路径、查询参数、Body 结构或 Host header 的具体值）。缺少这些特征，无法锚定具体端点或构造高特异规则。 |
| CVE-2026-162065 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-162065 描述了 jiuwenswarm sandbox server 缺失认证漏洞，攻击者可未经授权访问 /api/v1/sandboxes 进行沙箱管理、文件传输和命令执行。但提供的材料中未包含具体的 PoC 请求片段、目标端点路径细节、请求方法、参数结构或有效载格式。仅凭漏洞描述无法构建符合 NginxGuard 规则格式（需锚定具体端点、覆盖 |
| CVE-2026-162076 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-162076 描述了 Rasa 代码中的路径遍历漏洞，涉及 _pull_model_and_fingerprint() 函数中模型服务器文件名头部的未经清理处理。然而，提供的描述仅提及 'unsanitized model server filename headers' 和 'absolute paths or ../ sequences'，并未明确说 |
| CVE-2026-162078 | SKIP | LOW | The vulnerability is triggered by emailing a helpdesk mailbox with a malicious Microsoft 365 attachment filename; no HTTP request endpoint, method, path, or request-side payload fingerprint is provide |
| CVE-2026-162082 | SKIP | HIGH | CVE-2026-162082 affects the gh-dash CLI tool's local shell command construction from issue titles, not an HTTP request endpoint or web-facing payload. No request-side feature, endpoint, or HTTP finger |
| CVE-2026-162122 | SKIP | HIGH | CVE-2026-162122 影响的是 SUCHAI Flight Software 的嵌入式 OBC Command Handler（src/system/cmdOBC.c），属于卫星飞行软件的命令处理组件。没有 PoC 或证据片段，且该组件并非标准 Web 应用，无法确定其网络协议、端点路径或请求侧特征。材料不足以构建有效的 WAF 规则。 |
| CVE-2026-162131 | SKIP | HIGH | 该 CVE 描述的是 Achal Dhir Open DHCP Server 2.01 中本地执行的越界写入漏洞（OpenDHCPServer.cpp::openSection），不属于 Web/HTTP 服务，且材料未采集 PoC，无法从描述中提取任何 URI、args、body、header 等请求侧特征，不足以编写 NginxGuard WAF 规则。 |
| CVE-2026-162161 | SKIP | HIGH | The provided material identifies an authorization flaw on /api/v1/system/variables but gives no PoC or request-side details such as HTTP method, parameters, body, or headers. A blanket block of that e |
| CVE-2026-162163 | SKIP | LOW | No PoC or request-side format is provided. The description identifies a DDP-level prototype-pollution issue involving __proto__ selectors and /users/updateAsync, but it does not specify the concrete H |
| CVE-2026-162164 | SKIP | HIGH | 材料仅提供 CVE 文字描述，未提供 PoC 片段及具体的 DDP 请求端点、URI、参数名或 payload 编码细节，无法锚定具体请求侧特征，禁止猜测。 |
| CVE-2026-162178 | SKIP | HIGH | No PoC or exploit payload was collected. The description identifies the vulnerable endpoint (/www/cgi-bin/cstecgi.cgi) and component (VPN Lease Parser via getVpnAccountCfg), but without the actual req |
| CVE-2026-162192 | SKIP | HIGH | 材料仅提供 CVE 描述（Tenda AC6 GetUrlValue 栈溢出），未采集到 PoC 片段，无法确定请求 URI、参数名、Payload 特征等请求侧信息，不足以编写锚定具体端点或高特异指纹的 WAF 规则，禁止猜测，故输出 SKIP。 |
| CVE-2026-162381 | SKIP | HIGH | The CVE describes a local libqb IPC filesystem race/symlink privilege escalation, not an HTTP request-side vulnerability; no endpoint or request payload fingerprint is available to anchor a WAF rule. |
| CVE-2026-162399 | SKIP | HIGH | The vulnerability is in the Redis/Valkey resource agent's unsafe handling of a managed server's INFO response and is exploited through Redis client commands, not through an identifiable HTTP request e |
| CVE-2026-162437 | SKIP | LOW | CVE-2026-162437 affects xsdata's code generator when processing crafted XSD/WSDL files; the provided material does not identify an HTTP endpoint, request parameter, or other request-side feature that  |
| CVE-2026-162530 | SKIP | HIGH | 材料仅提供端点 /api/v1/access-tokens 和方法 POST/PUT，以及模糊的 'wildcard policy statements' 描述，未给出具体请求体字段、参数名、通配符 payload 或 PoC 片段；无法锚定高特异 payload 指纹，且规则禁止仅按 method 或泛化路径拦截，因此必须 SKIP。 |
| CVE-2026-162547 | SKIP | LOW | 仅描述了未授权访问 storage/imports 下可预测时间戳文件名，未提供可确定的请求路径、文件名格式、HTTP 方法或请求侧指纹；按要求不猜测。 |
| CVE-2026-162566 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-162566 描述了 openDCIM 登录 LDAP 认证绕过漏洞，但仅提供了认证流程和默认凭据信息。PoC 片段标记为未采集，仅凭描述无法确定具体的 URI、参数、Body 结构、Header 名称或 Method 等请求侧特征。 |
| CVE-2026-162574 | SKIP | LOW | 材料不足以确定请求侧特征。CVE 描述仅提及 'user[role]=admin' 在 POST 到 /auth/user/password/register, 但未提供完整的 PoC 请求细节、具体的 URI 路径、查询串结构、请求体格式或 Header 信息。缺少这些具体的请求侧特征, 无法构造符合 NginxGuard 规则格式的精准检测条件。 |
| CVE-2026-162577 | RULE | HIGH | CVE description explicitly identifies the vulnerable endpoint (POST /y2b/subtitle), the vulnerable parameter (locale), and the injection technique (single quote + shell metacharacters interpolated int |
| CVE-2026-162586 | SKIP | LOW | 材料不足：仅有 CVE 文字描述，未提供 PoC 片段，也未给出具体 URI 路径、token 参数名、注入 payload 格式等请求侧特征，无法锚定具体端点或高特异 payload 指纹，不得猜测生成 WAF 规则。 |
| CVE-2026-162590 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-162590 描述的是 Portr SSH 服务器中 cancel-tcpip-forward 请求的授权绕过漏洞，属于 SSH 协议层面的安全问题。提供的材料为 GitHub 代码链接和漏洞描述，未包含具体的 HTTP/Web 请求特征、URL 路径、查询参数、HTTP 头部或请求体模式。NginxGuard WAF 规则仅适用于 HTTP/HTTPS |
| CVE-2026-162635 | SKIP | MEDIUM | The vulnerability is a stack-based buffer overflow in the ADCS Power Control Telecommand Handler of upsat-ecss-services, a satellite embedded system. The PoC reference page content is truncated and do |
| CVE-2026-162739 | SKIP | MEDIUM | The CVE describes OS command injection via the ParameterArray argument in the Lan1_SetIpv4StaticIp/Lan2_SetIpv4StaticIp functions of ICP DAS UA-2200. However, the provided materials do not reveal the  |
| CVE-2026-162740 | SKIP | MEDIUM | The PoC reference page did not yield the actual exploit payload or HTTP request details. While the CVE description identifies the vulnerable endpoint (/app/Web/Server/ArmAngstromInstructionSet.js), th |
| CVE-2026-162750 | SKIP | MEDIUM | 材料仅指出 InHand IR302 至 3.5.119 的 tcpdump.cgi 存在通过 iface 参数的远程 OS 命令注入，但所给 PoC/证据片段为 GitHub 页面导航 UI 文本，未披露实际 iface 注入载荷或 shell 元字符模式；无法锚定高特异性请求侧指纹，若仅按 tcpdump.cgi 含 iface 拦截会误拦截合法功能，故不构造规则。 |
| CVE-2026-162879 | RULE | HIGH | The CVE describes unauthenticated path traversal through the file parameter on the download-pdf and download-txt endpoints. The rule anchors both specific endpoints and blocks requests whose raw query |
| CVE-2026-162950 | RULE | MEDIUM | 材料仅明确了受影响端点 /goform/WifiExtraSet 及易受攻击参数 wpapsk_crypto，未提供具体溢出负载、长度阈值或参数位置（查询串/请求体），因此规则锚定该端点与参数名，不猜测具体攻击载荷。 |
| CVE-2026-22855 | SKIP | LOW | The vulnerability is in FreeRDP's RDP smartcard SetAttrib path and no HTTP request-side feature or PoC is provided; NginxGuard WAF rules cannot safely target this non-HTTP/binary protocol behavior. |
| CVE-2026-22857 | SKIP | HIGH | CVE-2026-22857 is a heap use-after-free in FreeRDP's irp_thread_func, which is a client-side RDP protocol implementation vulnerability. There is no HTTP request-side attack surface — the vulnerability |
| CVE-2026-24425 | SKIP | HIGH | 材料仅包含 CVE 文字描述与参考链接，未提供 PoC/证据片段，无法确定 HTTP 请求侧的具体 URI、参数名、Payload 指纹等特征，不足以编写锚定端点或高特异 payload 的 WAF 规则，禁止猜测，故输出 SKIP。 |
| CVE-2026-25234 | SKIP | LOW | 材料仅提供漏洞描述（类别删除通过 category id 进行 SQL 注入），未提供 PoC 或具体请求侧特征（URI 路径、参数名、HTTP 方法、Payload 格式），无法锚定具体端点或高特异指纹，依据要求必须输出 SKIP。 |
| CVE-2026-25236 | SKIP | LOW | The CVE description only states a SQL injection risk in karma queries due to unsafe literal substitution for an IN (...) list, but provides no request endpoint, parameter name, or payload fingerprint  |
| CVE-2026-25238 | SKIP | HIGH | The provided material only describes a SQL injection in bug subscription deletion via a crafted email value and explicitly states no PoC was collected. It does not specify the endpoint, HTTP method, p |
| CVE-2026-27697 | SKIP | LOW | The provided material only states that baserCMS has a SQL injection vulnerability in blog posts before 5.2.3; it does not identify the vulnerable endpoint, parameter, or request-side payload fingerpri |
| CVE-2026-28399 | SKIP | HIGH | No PoC or request-side details are provided; the description only identifies an authenticated Creator-role SQL injection via the DATEADD formula unit parameter, so the endpoint, method, payload, and e |
| CVE-2026-29009 | SKIP | HIGH | The vulnerability is in U-Boot's NFS client (nfs_readlink_reply), triggered by malicious NFS server READLINK responses, not by an HTTP request feature that NginxGuard can inspect. No HTTP endpoint, me |
| CVE-2026-30877 | SKIP | LOW | 材料仅指出漏洞位于 baserCMS update 功能且需管理员权限，未提供具体请求路径、参数名、Payload 或 PoC 片段，无法锚定具体端点或高特异请求侧特征，因此无法生成 WAF 规则。 |
| CVE-2026-30880 | SKIP | LOW | The provided material only states that baserCMS before 5.2.3 has an OS command injection vulnerability in the installer, but it does not include the vulnerable endpoint, request parameters, or payload |
| CVE-2026-33747 | SKIP | HIGH | The provided material describes a BuildKit custom-frontend API/file-write issue but contains no collected PoC or request-side signature. It does not identify a specific HTTP endpoint, method, header,  |
| CVE-2026-34931 | SKIP | LOW | 材料仅提供 CVE 描述与补丁版本，未提供 PoC 或证据片段，无法确定具体受影响端点、重定向参数名或 payload 指纹，不足以构建满足高特异性要求的 WAF 规则，避免误报或猜测。 |
| CVE-2026-34932 | SKIP | HIGH | CVE-2026-34932 描述仅为 hoppscotch 的存储型 XSS 可导致 CSRF，未提供 PoC 或请求侧特征片段。无法确定具体受攻击端点、payload 指纹或请求结构，不满足制定精确 WAF 规则的前提条件。 |
| CVE-2026-35478 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-35478 描述了 InvenTree API 认证绕过漏洞，攻击者通过 POST /api/user/tokens/ 端点在 user 字段中注入目标 User ID 即可获取他人 API 令牌。但提供的材料仅包含 CVE 基础信息、严重级别及修复提交链接，并未提供具体的 PoC 请求包结构、参数名称、Body 内容或 Header 格式等关键技术细节 |
| CVE-2026-39351 | SKIP | LOW | 材料仅提供 CVE 描述，指出 Frappe 存在通过 API 漏洞无限制访问 Doctype 的问题，但未提供具体 PoC、请求端点、参数名、payload 特征或修复补丁细节，无法锚定具体请求侧特征，禁止猜测，故输出 SKIP。 |
| CVE-2026-43639 | SKIP | HIGH | PoC/证据片段未采集，仅凭 CVE 描述无法确定请求体、查询参数或 header 等具体请求侧特征，无法编写锚定高特异 payload 指纹的 WAF 规则；且规则禁止仅按 method 或泛化路径拦截。 |
| CVE-2026-44815 | SKIP | HIGH | 该漏洞是 Windows DHCP Client 中的栈溢出漏洞，属于 Windows 操作系统层面的网络协议漏洞，不涉及 Web 应用请求侧特征。没有 PoC 片段，且 DHCP 协议流量无法通过 Nginx WAF 的 HTTP 请求条件进行拦截。材料不足以确定任何可用的请求侧特征。 |
| CVE-2026-54392 | SKIP | HIGH | 材料不足以确定 HTTP 请求侧特征：未提供联系人管理端点的具体 URL、Mobile 字段的参数名、请求方法、内容类型，以及 PoC 请求片段；漏洞发生在服务器端 Perl 反引号内对已存储联系人 Mobile 字段的拼接执行，而非直接由 WAF 可观察的单次 HTTP 请求注入，无法编写锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2026-55999 | SKIP | HIGH | The CVE describes a local X server font parsing issue involving PCX fonts and SetFont, with no collected PoC or HTTP request-side characteristics; a WAF rule cannot be anchored to a specific endpoint  |
| CVE-2026-56108 | SKIP | HIGH | 材料仅提供漏洞描述，未提供 PoC 片段、具体 HTTP 端点路径、节点 host 字段的参数名、请求方法或内容类型，无法锚定具体请求侧特征，禁止猜测端点或 payload 指纹。 |
| CVE-2026-56110 | SKIP | HIGH | The provided material describes an OS command injection in FirstWave NMIS escalation policy configuration/triggering, but contains no collected PoC or request-side characteristics such as endpoint, me |
| CVE-2026-56123 | SKIP | HIGH | 该漏洞为 socat SOCKS5 代理协议层的堆缓冲区溢出，涉及 DOMAINNAME 回复解析器的符号扩展缺陷，不属于 HTTP 请求层特征；且未提供 PoC/证据片段，无法从材料中确定可用于 NginxGuard 内联条件（uri/args/body/header/cookie/method/content_type）的请求侧特征，禁止猜测。 |
| CVE-2026-58117 | SKIP | LOW | 材料仅提供漏洞组件（lib/NMISNG/Node.pm）和后端执行机制（nmap 单字符串管道 open()），未提供可触发该漏洞的具体 HTTP 端点、请求参数名、请求体格式或 payload 指纹；PoC/证据片段亦标注未采集到。依据要求，请求侧特征不足时必须输出 SKIP，不得猜测路径或参数。 |
| CVE-2026-60104 | SKIP | LOW | 材料仅提供端点 POST /auth-requests/admin-request 和体中 email 字段的模糊描述，未提供 PoC 或具体请求体格式、字段名、值模式等请求侧特征，无法构建高特异性规则；根据要求，材料不足以确定请求侧特征时必须输出 SKIP。 |
| CVE-2026-61522 | SKIP | HIGH | The material describes a sandbox escape in a Pyodide-based Python sandbox via unrestricted ctypes and emscripten_run_script, but it contains no collected PoC and no request-side details such as endpoi |
| CVE-2026-65691 | SKIP | HIGH | PoC/证据片段未采集，且描述仅提供路由模式 /api/{all} 而未给出具体 URL 路径结构、类名、方法名或参数名等请求侧特征，无法锚定具体端点或高特异 payload 指纹，禁止猜测，故输出 SKIP。 |
| CVE-2026-66726 | SKIP | LOW | 材料不足以确定请求侧特征。CVE 描述了逻辑漏洞（缺少授权检查）和端点路径 (/api/v1/users/register, /api/v1/users/passwordchange)，但未提供具体的 PoC 请求细节、载荷格式、查询参数、请求体结构或头字段信息。仅凭路径和方法无法构建符合 NginxGuard 规则格式的条件，特别是 args/body/cookie/re 正则需要具体模式。 |
| CVE-2026-69797 | SKIP | LOW | The provided material only describes a client-side use-after-free in Microsoft Office PowerPoint and contains no HTTP request-side endpoint, payload, or protocol feature that can be anchored in a WAF  |
| CVE-2026-70130 | SKIP | HIGH | The material only describes a local Microsoft Office heap-based buffer overflow and states that no PoC was collected; it provides no request-side endpoint, method, header, body, or payload fingerprint |
| CVE-2026-71999 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-71999 描述了 Robustel M1200 /weblogin 端点的 OS 命令注入漏洞，但 PoC 片段缺失。仅凭描述无法确定 username 参数的具体传输方式（如 query string、POST body 还是 header）、参数名称以及触发条件（认证失败时的具体行为）。缺少这些信息，无法构建精准的 NginxGuard 规则。 |
| CVE-2026-73684 | SKIP | HIGH | 材料仅提供漏洞文本描述（callnumber() handler、my_phonebook 模块、ombu-helper dial_number），未提供具体 HTTP 端点路径、请求参数名、请求体格式或 PoC 片段，无法锚定具体请求侧特征，因此无法生成 WAF 规则。 |
| CVE-2026-82515 | SKIP | LOW | The provided material only describes the vulnerability at a high level and does not include a PoC or concrete HTTP request-side features such as endpoint, method, parameter names, or payload fingerpri |
| CVE-2026-89014 | SKIP | LOW | The description identifies the vulnerable endpoint and the pid field, but no PoC or request format is provided. The exact placement and encoding of operation 552 and pid (query, body, JSON, or other p |
| CVE-2026-89015 | SKIP | LOW | The description identifies /cgi-bin/webproc.cgi and operation 552, but does not specify the request parameter name, placement, or exact payload needed to distinguish malicious requests from legitimate |

> 草稿仅写入 report/llm/2026-12-31/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
