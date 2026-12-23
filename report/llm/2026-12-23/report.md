# LLM 旁路转换报告 2026-12-23

模型: `openai/gpt-4o-mini` | 本轮处理 8 条 | 当日累计 90 条 | 当日草稿 7 条 | 队列剩余 100 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2019-0875 | SKIP | HIGH | 给定材料只有 CVE 描述以及 NVD/MSRC 通告链接，说明 Azure DevOps Server 2019 未正确执行项目权限，属于权限模型缺陷。材料没有提供任何 HTTP 端点、参数、请求头、载荷或 PoC 请求片段，无法确定请求侧的高特异特征；按规则 1、2 不得猜测，因此不生成规则。 |
| CVE-2020-37294 | SKIP | HIGH | 该漏洞位于 libparistraceroute 客户端 whois_query()：由攻击者控制的 WHOIS 服务器通过 TCP 43 端口返回无换行的超长响应行，触发 1000 字节栈缓冲区溢出。这不是发往 Web 服务的 HTTP 请求；给定材料未提供任何可被 WAF 检查的 URI、查询串、请求体、Header 或 Cookie 特征。因此，在允许的 HTTP 条件范围内无法构造锚定该攻 |
| CVE-2021-23166 | SKIP | LOW | 材料仅说明 Odoo 15.0 及更早版本存在沙箱问题，已认证管理员可读写服务器本地文件，但未提供具体 HTTP 端点、参数名、payload 形态或可引用的 PoC 请求片段。因此无法在不猜测的前提下确定请求侧特征，无法构建锚定端点或高特异 payload 的规则。 |
| CVE-2021-48010 | SKIP | HIGH | 材料描述的是 Node.js 库 find-process 在 lib/find_process.js 中的 OS 命令注入：攻击者控制 find('pid', value) 的 pid 参数，把分号、反引号或 $() 注入 ps 命令。这属于进程内 API 调用，不是 HTTP 请求；材料没有给出任何 Web 端点、路由、查询参数或请求体格式，无法确定请求侧特征。若按通用 shell 元字符在参 |
| CVE-2022-2825 | SKIP | HIGH | 该漏洞存在于 Kepware KEPServerEX 6.11.718.0 的文本编码转换处理中，是一个 OPC UA/工控协议的栈缓冲区溢出漏洞，攻击通过专有协议触发，并非 HTTP 请求。给定材料未提供任何 HTTP 端点、URI、查询参数、请求体、Header 或 Cookie 等请求侧特征，因此无法构造可锚定具体端点或高特异 payload 的 NginxGuard combo 规则；按约 |
| CVE-2022-28685 | SKIP | HIGH | 该漏洞是 AVEVA Edge 桌面软件在解析 APP 文件时触发的反序列化漏洞；利用漏洞需要用户打开本地恶意文件或访问恶意页面，而给定材料没有提供任何 HTTP 请求侧特征，例如端点、URI、查询参数、请求头、请求体或具体的载荷指纹。因此无法据此构造满足要求的 NginxGuard WAF 规则。 |
| CVE-2022-33246 | SKIP | HIGH | CVE-2022-33246 是 Qualcomm Audio 模块中的内存损坏问题，触发场景为从用户空间以无效 session id 发起 voice call session，属于固件/驱动/IPC 层漏洞。给定材料仅包含 CVE 描述与元数据，没有任何 HTTP 端点、请求参数、query/body/header/Cookie 等请求侧特征，无法据此确定 NginxGuard combo 规 |
| CVE-2023-22651 | SKIP | HIGH | 材料仅描述 Rancher 从 2.6.x/2.7.x 升级到 2.7.2 后 admission Webhook 更新逻辑失败导致配置错误，属于集群内部权限管理缺陷；没有提供可观测的 HTTP 端点、路径、查询参数、请求头、Cookie 或请求体特征，无法在不猜测的情况下构造请求侧 WAF 规则。 |
| CVE-2023-25619 | SKIP | HIGH | 该 CVE 描述的是 Schneider Electric 控制器在 Modbus TCP 协议通信中因异常条件检查不当导致的拒绝服务（CWE-754）。Modbus TCP 是工业控制协议，并非 HTTP，材料中也没有给出任何 HTTP 请求侧特征，例如 URI、查询串、请求头、Cookie 或请求体指纹。NginxGuard 的 combo 规则只能检查 HTTP 请求的内联条件，因此无法依据 |
| CVE-2024-40883 | SKIP | HIGH | 材料仅描述 ELECOM 无线路由器存在 CSRF，攻击者可诱导已登录管理员访问恶意页面以更改登录 ID/密码等；未给出任何具体端点路径、参数名、请求体或可区分的请求侧 payload 指纹。仅凭 method/content_type 或泛化路径拦截违反规则要求，且无法构造同时满足命中攻击请求、不命中正常请求的高特异规则，故不生成规则。 |
| CVE-2024-6387 | SKIP | HIGH | CVE-2024-6387 是 OpenSSH sshd 中信号处理竞态导致的漏洞；攻击者通过未在时限内完成 SSH 认证触发它，属于 SSH 协议层问题。提供的材料中只有漏洞描述、发行版公告和扫描器仓库链接，没有 HTTP、Web 请求侧的 URI、查询串、请求体或载荷指纹，因此 NginxGuard 的 HTTP combo 规则无法可靠匹配该攻击；按规则，材料不足以确定请求侧特征时输出 SK |
| CVE-2026-100204 | SKIP | HIGH | 该 CVE 是 HEIF Image Extensions 中的本地释放后重用（use-after-free）漏洞，仅说明“本地执行代码”，未提供任何 HTTP 端点、请求参数、URI 路径、请求体或头部特征；PoC 链接仅为 GitHub 仓库引用，没有可用的请求侧载荷片段。因此无法锚定具体端点或高特异 payload 指纹，按规则要求应跳过。 |
| CVE-2026-102224 | SKIP | HIGH | 给定材料只包含CVE描述、参考链接和代码库元数据，没有提供 Azure CycleCloud 命令注入的具体端点、请求参数、payload 或任何请求侧特征，因此无法在不猜测的情况下构造出锚定具体端点或高特异 payload 的规则。 |
| CVE-2026-119015 | SKIP | HIGH | 材料仅包含 Adobe Experience Manager Forms 的通用代码注入漏洞描述，未提供受影响的端点、参数、请求头或 PoC 片段，无法确定高特异性的请求侧特征；根据要求，不得猜测，应输出 SKIP。 |
| CVE-2026-119016 | SKIP | HIGH | CVE-2026-119016 仅给出 Adobe Experience Manager Forms 反序列化导致 RCE 的描述，未提供任何 PoC、端点路径、参数名、请求体格式或 payload 指纹。无法仅凭描述确定请求侧特征，按规则不猜测，输出 SKIP。 |
| CVE-2026-120006 | SKIP | HIGH | CVE-2026-120006 描述仅说明 .NET Aspire 存在本地权限提升、敏感信息插入发送数据问题，材料没有给出任何具体 HTTP 端点、请求参数、请求体、Header 或 PoC 请求片段，无法在不猜测的情况下构造请求侧高特异规则。 |
| CVE-2026-120778 | SKIP | HIGH | CVE 描述为 .NET Aspire 本地临时文件权限不安全导致本地提权，属于本地文件系统权限类问题，不含任何 HTTP 请求侧特征（uri/args/body/header/cookie 等）。PoC 片段未采集，材料不足以确定锚定具体端点或高特异 payload 指纹的 WAF 规则。 |
| CVE-2026-125595 | SKIP | HIGH | 该 CVE 是 Windows Shell 的本地堆缓冲区溢出，且影响范围属于本地权限提升。现有材料只有漏洞描述，未提供 PoC、请求路径、参数、请求体或任何 HTTP 侧特征，因此无法确定可用于 WAF 的请求条件；如果强行编写规则，它会退化成按 method、content_type 或泛化路径拦截，违反“必须锚定具体端点或高特异 payload 指纹”的要求。 |
| CVE-2026-125605 | SKIP | HIGH | 该 CVE 属于 Windows Hyper-V 本地权限提升或本地代码执行漏洞，攻击面在本地的 Hyper-V 组件，不涉及 HTTP 请求、Nginx 或 Web 端点；材料中没有任何可用于构造 WAF 规则的请求侧特征（Endpoint、参数或 Payload），因此无法锚定具体端点或高特异指纹。 |
| CVE-2026-127973 | SKIP | HIGH | 材料仅描述 Windows IIS 存在越界读取导致拒绝服务，未给出任何具体端点、参数、请求体或 payload 特征；无法在不猜测的前提下确定高特异性的请求侧规则。 |
| CVE-2026-127980 | SKIP | HIGH | 描述仅说明 Windows NFC Class Extension 存在堆缓冲区溢出，影响为需在相邻网络内已获授权的攻击者提升权限；未提供 CVE 对应的 HTTP 端点、请求头、参数、Body 或任何 PoC 片段，无法从请求侧确定可锚定的特征，猜测规则会误报，因此跳过。 |
| CVE-2026-132867 | SKIP | HIGH | 给定材料仅包含 CVE 编号、描述和通用漏洞元数据 JSON，未提供任何 AEM Forms 端点路径、请求参数名或可用的 path traversal payload 指纹；仅凭描述中的 'Path Traversal' 类别无法锚定具体请求侧特征，若生成规则将只能猜测通用路径或遍历字符，违反高特异性要求。 |
| CVE-2026-133557 | SKIP | HIGH | 该漏洞发生在 DNS-over-QUIC（DoQ）协议栈和 libngtcp2 库层：Unbound 在确认缓冲区内容长度时，未把 2 字节长度前缀计入，因此过早释放内存，导致 use-after-free。触发条件是服务端以 --with-libngtcp2 编译，并配置了 quic-port 监听；攻击流量是 QUIC 传输层数据包。给定材料没有提供任何 HTTP 请求特征（例如 URI、ar |
| CVE-2026-133569 | SKIP | HIGH | 该漏洞是 Unbound 在 DoQ/QUIC 协议处理中的并发释放后使用（UAF）：当两个连接使用相同 stream ID 时，mesh query jostling 会清理错误的活跃流。利用依赖 DoQ 编译支持、quic-port 配置及多连接并发时序，材料未给出任何可用 HTTP 请求侧特征（uri、args、body、header、cookie、method 或 content_type |
| CVE-2026-134090 | SKIP | HIGH | 材料仅包含 SQL Server 权限管理类漏洞的描述与 NVD/CISA 元数据，未提供任何请求侧特征（端点、参数、payload 片段），无法锚定具体端点或高特异指纹，按规则要求不猜测。 |
| CVE-2026-138442 | SKIP | HIGH | CVE 描述和 PoC/证据片段仅说明 ServiceNow AI Platform 存在未认证的沙箱逃逸与任意代码执行，未提供具体端点路径、请求参数名、请求体结构或可选用的高特异 payload 指纹。材料虽提到 Unsafe Reflection 和脚本沙箱绕过，但无请求侧可观测特征；若按 method、content_type 或泛化路径构造规则，会违反禁止猜测和禁止泛化拦截的要求，因此无法 |
| CVE-2026-144980 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-145459 | SKIP | HIGH | 材料仅为 CVE 元数据与描述，属于 Apple iOS/iPadOS MobileBackup 在处理恶意构造的 SQLite 数据库时的本地备份文件解析漏洞，无任何 HTTP 请求侧特征（端点、参数、请求体、请求头或高特异 payload 指纹），无法在不猜测的前提下构造锚定具体端点的 WAF combo 规则。 |
| CVE-2026-148703 | RULE | MEDIUM | 材料给出了精确端点、POST 方法和 JSON 请求体字段 filterBodyPartSubConditions 与 columnName，并说明 columnName 未校验即用于数据库查询；因此可针对该端点拦截 columnName 含 SQL 注入特征的导入请求。由于材料未给出完整 PoC 载荷，置信度为 MEDIUM。 |
| CVE-2026-148704 | SKIP | HIGH | 材料只说明 N-central 以 root 身份运行的脚本读取数据库中的 UI Port 配置且未校验其为端口号，因此可导致命令注入；但没有给出攻击者修改该存储设置所用的 HTTP 端点、参数名、请求体格式或高特异 payload 指纹。无法仅凭现有材料确定可靠的请求侧特征，若按泛化路径或仅按 method/content_type 编写规则将违反要求 1 与 2，因此跳过。 |
| CVE-2026-148705 | SKIP | HIGH | 材料仅说明 N-central Web 界面中的页面标题、品牌自定义文本和报告类别处理存在 OGNL 表达式注入，并提到 ${…}/%{…} 及 getText()，但未提供具体端点、参数名、请求方法或可确认的完整 payload 指纹。无法仅凭这些信息构造锚定端点或高特异 payload 的请求侧规则，否则只能泛化拦截，因此跳过。 |
| CVE-2026-148706 | SKIP | HIGH | 材料仅说明漏洞机理（通过请求参数绑定篡改 profile setting 的存储值类型，从而加载任意 Java 类），未给出具体端点、参数名、profile setting 名称、类名或可观测 payload 指纹；参考链接片段仅为无关页面样式，无法据此确定请求侧特征，猜测规则会误伤正常请求。 |
| CVE-2026-148707 | SKIP | HIGH | 材料只说明 N-central 的品牌定制功能在将用户输入传给 LESS 编译器时缺少校验，但未给出具体端点、参数名或可用于请求侧检测的 LESS 插件指令 payload；PoC 片段仅为 CSS 变量样式，未展示注入请求。若仅根据 method、content_type 或泛化路径来拦截，会误伤正常请求，因此不生成规则。 |
| CVE-2026-148708 | SKIP | HIGH | 材料仅将问题描述为已认证低权限用户缺少对出站邮件中继（SMTP 认证）、磁盘诊断管理页面及自动化策略信息的权限检查，PoC 片段只提到 SMTPAuthenticationAction.prepare/edit、getMailRelayServerSetting 等方法名，未给出可用的 HTTP 端点路径、参数名或高特异请求指纹；无法在不猜测的情况下构造满足端点锚定要求的 WAF 规则。 |
| CVE-2026-155820 | RULE | HIGH | 材料明确给出了教师资料更新端点 guru/profile/update、上传字段 photo，以及上传 PHP 文件后可被执行的特征，因此可以锚定该端点，并检测 multipart 上传正文中 photo 字段的文件名是否使用可执行 PHP 扩展名。 |
| CVE-2026-155827 | REJECT | MEDIUM | 材料给出了绕过 dol_eval_standard() 沙箱的高特异 payload 结构：通过数组访问取出字符串键对应的函数并调用，例如 ['new User' => 'exec']['new User']('command')，且该表达式被放入 extrafield 的 computed 字段。由于材料未给出具体端点或参数名，规则只锚定该高特异表达式指纹，并同时覆盖 body/args 中的字 / AND 至少需要 2 个子条件 |
| CVE-2026-156254 | SKIP | HIGH | 材料仅说明 Linksys Velop LN1100 的 JNAP Diagnostics 组件中 ExecSysCommand 函数存在 cmd/param 参数命令注入，未提供具体 JNAP 端点路径、action 标识、请求方法、请求体 JSON 结构、参数编码形态或可利用的命令分隔/注入 payload。无法在不猜测的情况下锚定具体端点或高特异 payload 指纹，且仅凭 method/ |
| CVE-2026-156255 | RULE | HIGH | 材料明确给出受影响端点 /cgi-bin/container.cgi?CMD=install、参数 c_name 及路径遍历类型，可为该端点构造同时匹配明文与 URL 编码遍历序列的规则；未按方法或泛化路径拦截。 |
| CVE-2026-156257 | SKIP | HIGH | 材料只确认漏洞位于 delete_menu.php 的 Administrative Delete Handler，类型为 SQL 注入；但材料没有说明请求方法、注入参数名、参数位置（query 或 body），也没有给出任何实际利用 Payload。PoC 片段只是 GitHub 页面的导航菜单和 issue 标题，不包含 HTTP 请求细节。因为该文件对应的正常删除请求和攻击请求无法区分，所以 |
| CVE-2026-156272 | SKIP | HIGH | 材料只说明 SparkShop 在 sparkshop/app/common.php 的 getJWT 函数中使用硬编码 JWT 密钥，属于服务端密钥配置缺陷；未提供触发漏洞的 API 端点、JWT 参数名、认证头格式或可识别的高特异请求指纹，无法仅凭请求侧特征构造不误伤的 BLOCK 规则。 |
| CVE-2026-156336 | SKIP | MEDIUM | 材料仅确认漏洞位于 Basic Hotel Online Reservation System 1.0 的 add_query_reserve.php，漏洞类型为 SQL 注入；未给出任何 HTTP 参数名、请求方法、注入负载或 SQL 语法特征。若仅凭文件名 add_query_reserve.php 建规则，则会对该端点的所有正常请求一并拦截，不满足“锚定具体端点或高特异 payload 指纹 |
| CVE-2026-156337 | SKIP | HIGH | 给定材料只说明 TOTOLINK A950RG 的 /lib/cste_modules/wireless.so 中 setWiFiRepeaterConfig 函数因 apcliKey 参数导致栈溢出，但未提供实际 HTTP 请求路径、参数如何提交（query、 body 或 JSON 字段）或 PoC payload 特征；无法在不猜测的情况下构造满足端点或高特异 payload 指纹要求的规则 |
| CVE-2026-156339 | SKIP | HIGH | 材料只给出了固件库中的函数名 setIPv6LanCfg.set_DhcpSParam 和参数名 interfacenameds，既没有给出触发该漏洞的 HTTP 端点路径、请求方法、Content-Type，也没有给出参数在查询串或请求体中的实际编码方式及具体溢出 payload 指纹。PoC 片段仅包含 GitHub 页面导航文字，没有请求样本。如果仅凭参数名或泛化路径构造规则，就会变成猜测， |
| CVE-2026-156340 | SKIP | HIGH | 材料只提供了受影响函数 setWiFiWdsAddConfig、文件 wireless.so 和参数名 wdsList；这些内容没有给出调用该函数的 HTTP 端点、URI、参数位置、请求体格式或特征明显的 payload 指纹。因此无法满足“锚定具体端点或高特异 payload 指纹”的要求，也不应猜测请求侧特征。 |
| CVE-2026-156342 | SKIP | HIGH | 该漏洞位于 RT-Thread 实时操作系统（RTOS）的 rt-link 组件（components/utilities/rt-link/src/rtlink.c 中的 _long_handle_second 函数），触发原因是长帧重组时会发生越界写。所给参考材料和 PoC 片段只描述了固件代码层面的缺陷以及修复提交，没有提供任何 HTTP 请求特征，因此无法确定 uri、args、body、h |
| CVE-2026-156354 | SKIP | HIGH | Given materials identify the vulnerable function (landap_change_idpassword) and component (lanconfig) but provide no concrete HTTP endpoint, parameter names, or payload syntax. The PoC section explici |
| CVE-2026-156441 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156442 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156546 | SKIP | HIGH | 该漏洞位于 OpenStack meta-operator 的 Kubernetes 资源协调与命名空间归属判断逻辑中，利用方式是已认证用户在项目命名空间创建同名 OpenStack 自定义资源，触发 operator 改写集群级 RoleBinding 和 admission webhook 配置。给定材料未提供任何可由 WAF 识别的具体 HTTP 端点、请求路径、查询参数、请求体或头部特征， |
| CVE-2026-156583 | SKIP | HIGH | 材料只提供了端点路径 /www/cgi-bin/cstecgi.cgi、函数名 setStaticDhcpRules、参数名 mac 和“命令注入”结论，没有给出实际 HTTP 请求的调用方式、参数编码以及具体的 payload 指纹。因此，如果不猜测请求侧特征，就无法构造同时满足端点锚定、高特异性以及 attack、normal 测试要求的内联规则。 |
| CVE-2026-156585 | RULE | MEDIUM | 材料明确给出端点 /cstecgi.cgi 与无需令牌的 getCrpcConfig/getCrpcCfg 处理路径；规则以该端点加具体处理名作为高特异指纹，同时覆盖原始查询串和请求体，避免仅按方法或内容类型拦截。因缺少完整 PoC 请求参数格式，置信度为 MEDIUM。 |
| CVE-2026-156587 | SKIP | HIGH | 给定材料只说明 TRENDnet TV-IP121W 存在硬编码凭据，但引用目录中与 PoC 请求相关的 poc-request.txt 只有文件名，没有给出其具体请求内容（目标端点、参数、凭据或 payload），因此无法确定请求侧特征。规则要求必须锚定具体端点或高特异 payload 指纹，而禁止只按 method/content_type 或泛化路径拦截，所以材料不足以写出规则。 |
| CVE-2026-156589 | SKIP | HIGH | 材料只说明 /bin/lanconfig 二进制中的 landap_authentication 函数存在栈缓冲区溢出，因为攻击者输入经 Base64 认证数据触发。但材料没有给出可观测的 HTTP 端点路径、参数名、请求头、Content-Type 或具体 payload 字节特征；因此无法把规则锚定到具体端点或高特异 payload 指纹。按约束不得猜测请求侧特征，故输出 SKIP。 |
| CVE-2026-156591 | SKIP | HIGH | 材料仅说明 /var/www/infMain.sh 的 doIt 处理 QUERY_STRING 导致 OS 命令注入，但未给出可请求的具体端点 URI、参数名或高特异 payload 指纹（如具体注入字符/命令模板），无法在不猜测的前提下构造锚定端点或 payload 的规则；仅按 method/content_type 或泛化路径拦截亦被禁止。 |
| CVE-2026-156598 | SKIP | HIGH | 现有材料只说明 Landing-CMS 的 assets/vendor/responsive_filemanager_9.12.1 目录下的 Responsive FileManager 端点缺少认证，并可能造成任意文件写入或删除、持久化 XSS；但材料没有给出具体端点名称、请求方法、参数或 PoC 载荷。“缺少认证”本身无法形成可用于区分的请求侧特征；若只按该目录前缀拦截，又会影响正常的文件管理 |
| CVE-2026-156604 | SKIP | HIGH | 材料仅说明 shttpd 的 delVpnAccountCfg 函数在操作 delRuleN 参数时存在栈缓冲区溢出，未提供可访问的 HTTP 端点路径、参数提交位置或具体 PoC 载荷，因此无法在不猜测的前提下构造请求侧规则来锚定具体端点或高特异载荷指纹。 |
| CVE-2026-156833 | SKIP | HIGH | 该漏洞位于 D-Link DIR-882 固件的 /sbin/tr069 二进制组件中，触发点是 TR-069 CWMP 客户端的 stun_udp_conn_req_handle 函数处理 UDP STUN Connection Request 报文，导致栈溢出。它不是 HTTP 请求处理路径，给定材料也没有给出任何 HTTP 端点、URI、查询串、请求体或头部的特征，因此无法用 NginxGu |
| CVE-2026-156839 | SKIP | HIGH | 材料只说明了源码文件和函数 getOpEncryptionKey 以及参数 opId，并指出这会导致硬编码凭据，但没有给出具体的 HTTP 端点、请求参数、请求头、Body 内容或高特异性 payload 特征。因此，无法据此安全构造可锚定该漏洞请求侧特征的 WAF 规则，按规则约束必须输出 SKIP。 |
| CVE-2026-156841 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-156901 | SKIP | HIGH | 材料仅披露漏洞位于 cloud/astrowarp.lua 的 commands.astrowarp.virtual_ip_info 函数，并指出可通过 virtual_ip_info 字段实施命令注入，但未提供 HTTP 端点路径、请求方法、参数所在位置（query/body/header）、参数编码形式或具体攻击 payload。仅凭现有信息无法锚定具体端点或高特异 payload 指纹，编写 |
| CVE-2026-156907 | SKIP | HIGH | The provided material identifies checkout.php as the vulnerable file and product_id/tenant_name as the affected arguments, but it does not include any actual HTTP request, parameter placement (query s |
| CVE-2026-156911 | SKIP | HIGH | 材料仅说明固件文件 /bin/webs 中 formUpload 函数的 binary 参数存在签名校验不当，未提供可远程访问的 HTTP 端点、请求参数格式或 PoC 载荷；/bin/webs 是固件内二进制路径，不能直接作为 URI 锚点，缺少可构造高特异规则及攻击/正常测试请求的请求侧特征。 |
| CVE-2026-156913 | SKIP | HIGH | 材料仅说明漏洞位于 /bin/webs 的 setWAN 函数且参数 pppUserName 触发越界写，未提供实际 HTTP 端点路径、请求方法、参数编码、Content-Type 或可用的高特异 payload 指纹；参考链接片段仅为 GitHub 目录列表，无法确定请求侧特征，因此按规则不得猜测。 |
| CVE-2026-156914 | REJECT | MEDIUM | 材料明确给出受影响的精确端点 /goform/formUploadConfig，可据此按具体端点拦截；但 PoC 片段仅为 GitHub 目录页，未提供触发越界读取的具体参数或 payload 指纹，因此无法做更细粒度的 payload 匹配，规则会覆盖该端点的所有请求。 / AND 至少需要 2 个子条件 |
| CVE-2026-157079 | SKIP | HIGH | 材料仅指出 RequestBrowserService.java 的 getFromSql 函数因 spellSqlWhere 参数导致 SQL 注入，并提及 Public Browser API，但未给出具体 HTTP 端点、请求方法、实际参数名或可用的注入 payload 指纹，因此无法在不猜测的前提下构造高特异性的 NginxGuard 条件规则。 |
| CVE-2026-157088 | SKIP | HIGH | 材料仅说明 Four-Faith F2A16 V4 的 Serial AT Command Configuration Interface 存在缺失认证，且攻击需在本地发起；未提供任何 HTTP 端点、路径、查询参数、请求体或请求头特征。缺少请求侧可观测指纹，无法锚定具体端点或高特异 payload，按要求不得猜测。 |
| CVE-2026-157089 | SKIP | HIGH | 材料仅说明 Four-Faith F-NR100 2.0 存在硬编码凭据问题且可远程利用，但未给出任何受影响的端点路径、参数名、请求头、认证载荷或凭据字符串等请求侧特征。硬编码凭据类漏洞无法在不猜测具体端点或 payload 指纹的情况下构造高特异性 WAF 规则，且禁止仅按 method/content_type 或泛化路径拦截，故输出 SKIP。 |
| CVE-2026-157092 | SKIP | HIGH | CVE-2026-157092 是 Python 库 ahknight httpsig（<=1.3.0）中 HeaderVerifier.__init__ 的密码学签名验证逻辑缺陷，属于库代码层面的实现问题。给定材料只包含 CVE 描述与漏洞库元数据，未提供任何请求侧特征（特定端点、URI、查询参数、请求体或 Header 的 PoC 载荷），因此无法在不猜测的情况下构造锚定具体端点或高特异载荷指 |
| CVE-2026-157109 | SKIP | HIGH | 材料只披露了受影响的端点 /API/api/info/DadosLicenciamento 和“missing critical step in authentication（认证缺少关键步骤）”这一概括，没有提供 PoC 请求方法、参数、认证头或 Cookie 的差异，也没有提供攻击载荷指纹。若仅按该路径拦截，就会同时命中正常请求；由于无法构造能区分攻击请求和正常请求的请求侧条件，因此不生成规则 |
| CVE-2026-157110 | SKIP | HIGH | 材料仅描述 GoldWay ERP 的 /API/api/profissional/RecuperaSenhaUsuario 存在 weak password recovery，但未提供 PoC 或请求片段，无法确定调用的方法、参数名、令牌/邮箱等请求侧特征，也无法区分正常密码找回与利用请求；按规则需避免泛化拦截，因此不足以生成规则。 |
| CVE-2026-157866 | SKIP | HIGH | 该漏洞存在于 LibVNCServer 的 VNC/RFB 协议服务端（Tight 编码器）中，攻击载荷是二进制 RFB 消息（SetPixelFormat 8/16 bpp、depth 24、SetEncodings Tight/TightPNG、FramebufferUpdateRequest），属于原始 TCP 二进制协议而非 HTTP。给定材料（CVE 描述与仓库/PoC 元数据）未提供任 |
| CVE-2026-157867 | RULE | MEDIUM | CVE 描述和公告明确说明，攻击端点与请求侧特征均位于 GET /api/daq 端点；攻击请求让 sids 参数表现为 JSON 对象，并在其中携带数值型 length 字段。规则只匹配该端点以及 sids 参数为对象、且对象中包含数值型 length 的形态，同时覆盖字面量与 URL 编码两种形式；由于未给出具体 length 阈值，规则不猜测固定阈值。 |
| CVE-2026-157907 | SKIP | HIGH | 材料未给出攻击请求与正常 OIDC 登录请求之间的可区分特征。该漏洞源于服务端将 OIDC 登录按邮箱 local-part 映射到本地用户；攻击者只需持有受信任 IdP 上邮箱 local-part 相同的账号并正常完成 OIDC 登录，回调请求本身（code/state 等）与正常登录一致。按 method/content_type 或泛化的 oidc 回调路径拦截会命中正常登录，且材料未提供 |
| CVE-2026-157911 | RULE | MEDIUM | CVE 描述明确将漏洞定位于 WorkAdventure map-storage 的 proxyFiles() 路径遍历，并指出攻击者通过百分号编码路径在解码后形成 ../，以绕过受 JWT 保护的 /private/files 路由。因此可用 /private/files 端点加解码后目录遍历序列作为请求侧指纹，不依赖方法或泛化根路径。 |
| CVE-2026-157914 | SKIP | HIGH | 材料仅描述 Admin.cfc invoke() 的认证缺失与 cfadmin schedule 逻辑，未给出可利用的 HTTP 请求路径、参数名/参数结构或可直接匹配的高特异 payload 指纹；无法在不猜测的前提下构造满足端点锚定要求的规则。 |
| CVE-2026-157917 | SKIP | HIGH | 给定材料只描述了 OpenJPIP 服务端 aux_streaming() 的整数下溢及辅助 TCP 传输导致的堆越界读取，未提供可观测的 HTTP 请求路径、查询参数、请求头或载荷片段，无法在不猜测的前提下锚定具体端点或高特异请求侧指纹。 |
| CVE-2026-157933 | SKIP | HIGH | CVE-2026-157933 是服务端 OAuth/OIDC 账号关联逻辑缺陷：LinkAccount() 在处理 Flow API 第三方登录时跳过了 email_verified 校验。给定材料只包含漏洞描述、源码文件路径和修复提交信息，未提供具体的 HTTP 端点、请求参数、回调路径或高特异性的 payload 指纹。攻击请求与正常 OAuth/OIDC 关联请求在 HTTP 层面取决于提 |
| CVE-2026-158145 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-158189 | SKIP | HIGH | 该 CVE 是 Kubernetes 多集群 Global Hub Operator 的权限提升问题，成因是租户创建的 MulticlusterGlobalHub/MulticlusterGlobalHubAgent 自定义资源（CR）被选为单例（singleton）后，使租户命名空间中的 ServiceAccount 获得过宽的集群权限。给定材料没有任何 HTTP 请求 PoC、API 端点路径 |
| CVE-2026-158192 | SKIP | HIGH | 材料仅描述 Agent Sandbox 路由器存在跨命名空间越权访问和代理请求的问题，未给出路由器的具体端点路径、参数名或请求载荷特征，因此无法在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的请求侧规则。 |
| CVE-2026-158535 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-158537 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-158539 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-158540 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-71358 | SKIP | HIGH | 材料仅提供 CVE 描述与元数据，未给出可确定请求侧特征的端点、参数或 payload 指纹。SSRF 利用形式可能因具体功能接口与参数而异，无法在不猜测的前提下编写锚定具体端点或高特异 payload 的规则。 |
| CVE-2026-7369 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-77208 | SKIP | HIGH | 给定材料仅说明 Flowable 的 process、case、task 变量 REST 端点存在 Java 反序列化漏洞，并提到变量类型为 serializable，但未给出具体端点路径、请求体字段结构、参数名、编码方式或任何实际 PoC 请求片段。因此无法在不猜测的情况下确定可锚定的端点或高特异 payload 指纹，按规则要求应输出 SKIP。 |
| CVE-2026-77209 | RULE | MEDIUM | 材料明确给出 management table data REST 端点的 orderAscendingColumn 和 orderDescendingColumn 参数会被未校验拼接进 ORDER BY 子句。虽然材料未给出精确 URL 路径，但这两个参数名高度特异，结合参数值中的 SQL 语法特征（引号、括号、分号、注释符或 SQL 关键字）可形成高特异 payload 指纹，因此按查询参数条 |
| CVE-2026-77229 | SKIP | HIGH | CVE-2026-77229 是 Zeebe 集群传输通道（SWIM gossip、cluster event、unicast、Raft 路径）上的 Java 原生反序列化漏洞，攻击流量走非 HTTP 的 Kryo/Atomix 自定义二进制协议和集群端口，而不是 Nginx 可解析的 HTTP 路径、查询串、请求体或 Header。给定材料（CVE 描述、提交与 PR 摘要）未提供任何 HTTP |
| CVE-2026-77231 | SKIP | HIGH | 材料只说明 Camunda 8 job streaming 后端对 tenantIds 的授权校验缺陷，未提供可请求侧识别的具体 HTTP 端点、请求路径、参数名、body 结构或高特异 payload 指纹；给出的片段仅为页面 HTML/CSS 与提交标题，不足以构造符合约束且不泛化的 WAF 规则。 |

> 草稿仅写入 report/llm/2026-12-23/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
