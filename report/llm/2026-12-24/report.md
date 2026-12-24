# LLM 旁路转换报告 2026-12-24

模型: `openai/gpt-4o-mini` | 本轮处理 8 条 | 当日累计 108 条 | 当日草稿 6 条 | 队列剩余 68 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2020-37295 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2022-20726 | SKIP | HIGH | 材料仅包含 Cisco IOx 多漏洞的概括性描述，未提供具体端点、参数、请求头或 PoC 片段；无法在不猜测的情况下确定请求侧特征，因此不生成规则。 |
| CVE-2023-33953 | SKIP | HIGH | 材料只给出了 gRPC HPACK 解析器层面的漏洞描述，包括 HPACK 变长整数用首部零字节扩展、逐帧的元数据溢出检查、CONTINUATION 帧导致的无限缓冲等；这些都属于 HTTP/2 二进制帧或 HPACK 层的状态，并不构成请求行层面的特征。该材料未提供 PoC，也没有提供任何可映射到 uri、args、body、header、cookie 等允许条件的端点或载荷指纹。此外，这类漏洞 |
| CVE-2023-4785 | SKIP | HIGH | CVE-2023-4785 是 Google gRPC 的 TCP 服务器因缺少错误处理而导致的拒绝服务漏洞，攻击通过建立大量连接实现，属于传输层或连接层上的行为；材料中没有提供任何具体的 HTTP 请求、特定端点或 payload 指纹，因此无法在不猜测的前提下构造出以具体请求特征为依据的 WAF 规则。 |
| CVE-2025-13517 | SKIP | HIGH | 仅凭 CVE 描述只能得知 IBM CPDS 使用了可预测的 salt，导致凭据可能被暴力破解或泄露；材料未提供任何 HTTP 请求侧的端点、参数、请求头、Cookie 或 payload 特征，因此无法制定出同时满足“锚定具体端点或高特异 payload 指纹”的 WAF 规则。 |
| CVE-2025-58068 | SKIP | LOW | 材料仅说明 Eventlet 0.40.3 之前的 WSGI 解析器因不当处理 HTTP trailer 段而存在请求走私风险，未提供 PoC 或任何具体的请求侧特征（如特定端点、分块编码/头字段组合、payload 指纹）。仅凭描述若按 Trailer 头或 chunked 泛化拦截，会误伤正常流量，且无法锚定具体攻击指纹，故不足以生成可靠规则。 |
| CVE-2025-71506 | RULE | MEDIUM | 描述明确给出可利用端点 /storage/save-json、请求方法 POST、filename 参数及 ../ 或绝对路径特征，足以构造请求侧规则；因无 PoC 且未展示完整 JSON 结构，规则仅锚定该端点并对 body 中的 filename 值检测遍历/绝对路径，保守置于 MEDIUM。 |
| CVE-2026-107344 | SKIP | HIGH | 材料只描述 IBM Power Systems 固件的 IBMi 分区引导加载器安全启动绕过漏洞，未提供任何 HTTP PoC、请求路径、参数、请求体或请求头指纹；攻击面是本地或固件镜像供应/修改，因此无法依据材料确定请求侧规则。 |
| CVE-2026-115511 | REJECT | MEDIUM | CVE 描述明确给出了一个不常见的注入参数 `_pods_id[sql]`，并指出未认证攻击者可通过 AJAX `process_form` 入口利用。由于没有 PoC，无法确认具体端点和 SQL 载荷，但该参数名本身具有较高特异性，因此可以针对参数名本身（包括 URL 编码后的括号形式）生成请求侧检测规则。 / AND 至少需要 2 个子条件 |
| CVE-2026-118361 | SKIP | HIGH | 该 CVE 涉及 IBM Power Systems 分区固件对 Linux 镜像验证的绕过（安全启动绕过），属于本地固件攻击面；攻击者需要诱导管理员加载其选择的 OS 镜像，因此这不是可通过 HTTP 请求内联条件（uri/args/body/header/cookie/method/content_type）识别的 Web 请求。材料中没有提供任何 PoC 或请求侧特征，因此无法构造锚定具体端 |
| CVE-2026-118520 | SKIP | HIGH | 材料未提供 PoC 片段，也未说明触发 RCE 的具体请求端点、HTTP 方法或 sanitize_callback 在 JSON 请求体中的实际键名与值形态；描述中的 POST /wp-json/bookster/v1/as-customer/profile 仅用于满足创建客户记录的前置条件，不足以确定攻击请求侧特征，按规则不得猜测。 |
| CVE-2026-11924 | SKIP | HIGH | 仅有漏洞描述，未提供 PoC、端点路径、参数名或请求载荷等请求侧特征，且描述明确为已认证特权用户在管理接口中的文件读写/删除问题，无法确定可用的 URI/args/body 指纹；按规则要求不得猜测。 |
| CVE-2026-12096 | SKIP | HIGH | 仅提供 CVE 描述（IBM Security Verify Access / Verify Identity Access 因 improper validation of tokens 可导致安全限制绕过），未采集到 PoC 或任何请求侧特征（端点路径、参数名、载荷指纹、header 结构均缺失）。无法在不猜测的前提下锚定具体端点或高特异 payload 指纹，因此按要求输出 SKIP。 |
| CVE-2026-125351 | SKIP | HIGH | 给定材料仅包含漏洞描述，未提供 PoC、请求示例或任何可用于确定请求路径、参数、正文或模板载荷指纹的信息，无法在不猜测的情况下构造高特异规则。 |
| CVE-2026-125464 | SKIP | HIGH | CVE 描述仅说明 Windows Performance Counters 存在堆缓冲区溢出、可通过网络利用，未提供具体端点、参数、请求体或 payload 特征，且 PoC 未采集到，无法从请求侧确定可锚定的高特异规则，按约束应输出 SKIP。 |
| CVE-2026-127068 | SKIP | HIGH | 材料仅说明存在缺失授权导致的安全限制绕过，未提供受影响端点、请求参数、头部、payload 或任何请求侧特征；无法在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2026-128880 | SKIP | HIGH | 材料只有 CVE 描述，没有 PoC 或请求侧特征：描述只说明已认证的团队作用域 API token 可以跨团队修改、禁用或删除 A2A agent，属于越权（授权作用域失效）类漏洞，没有给出 A2A agent 路由的具体路径、HTTP 方法、请求体字段或可识别的攻击指纹。因此，正常的跨团队管理请求与越权请求在请求侧形态上没有可区分的特征，且无法锚定具体端点；按规则要求不能猜测路径或仅按 met |
| CVE-2026-128882 | SKIP | HIGH | 该漏洞属于会话管理、业务逻辑层面的缺陷：密码重置后，此前签发的 JWT 在自然过期前仍保持有效。是否可利用该漏洞取决于服务端如何校验令牌，以及令牌的签发时间和密码重置时间，无法通过请求侧的 uri、args、body、header、cookie 或 method 中的固定特征可靠区分。攻击请求与正常请求可能完全相同，仅凭令牌有效性就决定了是否越权。同时未提供 PoC 或请求样本，无法锚定具体端点或 |
| CVE-2026-128883 | SKIP | HIGH | 材料仅描述 IBM ContextForge MCP Gateway 因授权不当导致敏感信息泄露，未给出受影响端点、参数、请求头、请求体或任何 PoC 特征；无法在不猜测的前提下确定请求侧锚点，因此不生成规则。 |
| CVE-2026-130564 | SKIP | HIGH | 给定材料只有漏洞描述，未提供 PoC、请求参数、端点路径或可识别的请求侧特征；无法在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2026-130570 | SKIP | HIGH | 材料仅描述 IBM ContextForge MCP Gateway 的签名声明缺陷（签名缺少 role、team、administrator 字段且无过期时间，未配置独立签名密钥时复用网关令牌签名密钥），未提供任何 PoC、请求路径、参数名、请求头或载荷特征；无法据此确定可用于 WAF 拦截的请求侧特征，且该缺陷属于服务端签名与信任模型问题，不产生高特异 HTTP 请求指纹，因此必须 SKIP。 |
| CVE-2026-13254 | SKIP | HIGH | 仅凭 CVE 描述无法确定可供请求侧匹配的具体端点、参数或高特异 payload 指纹。描述只提到在特定配置下对用户提供数据的密码学校验弱于预期，未给出受影响 URI、参数名或编码形态，属于泛化描述；若据此编写规则只能依赖 method/content_type 或泛化路径，违反规则要求。 |
| CVE-2026-13255 | SKIP | HIGH | CVE 描述仅指出 IBM Security Verify Access / Verify Identity Access 在特定配置下对用户提供数据的加密校验弱于预期，未给出具体端点、参数名、payload 形态或任何 PoC 片段，无法确定请求侧特征；按规则在材料不足时必须输出 SKIP。 |
| CVE-2026-13261 | SKIP | LOW | 材料仅描述 IBM Security Verify Access/Verify Identity Access 在特定配置下对用户提供数据的加密校验弱于预期，未提供任何 PoC、请求路径、参数名或 payload 特征，无法确定请求侧可匹配的端点或高特异指纹；依据规则不得猜测。 |
| CVE-2026-13296 | SKIP | HIGH | 材料仅有漏洞描述，未提供 PoC、请求路径、参数、头部或 payload 等请求侧特征，无法锚定具体端点或高特异指纹；按要求不得猜测。 |
| CVE-2026-133123 | SKIP | HIGH | CVE 描述仅说明 IBM ContextForge MCP Gateway 1.0.0–1.1.2 中 A2A 工具所引用的代理缺少授权检查，使已认证用户可借用其他租户的存储凭据调用其私有 A2A 代理。描述未给出任何具体端点路径、参数名、请求头、Content-Type 或 payload 指纹；且未采集到 PoC/证据片段，无法确定请求侧可区分特征。仅凭 method/content_typ |
| CVE-2026-139933 | SKIP | HIGH | 仅凭 CVE 描述无法确定具体端点、路径、参数或 payload 指纹；该漏洞属于 Microsoft Teams SDK 的加密签名校验缺陷（认证/签名验证逻辑错误），请求侧没有可锚定的高特异特征，且未采集到 PoC 片段，按要求必须输出 SKIP。 |
| CVE-2026-144359 | SKIP | HIGH | CVE-2026-144359 是 Visual Studio 的本地相对路径遍历提权漏洞，需要本地已授权的攻击者，属于主机/客户端侧文件操作问题，不是 HTTP 请求可观测的特征。材料未提供 PoC 或任何请求侧指纹（URI、参数、请求体、请求头、Cookie），无法锚定具体端点或高特异 payload，按规则必须输出 SKIP。 |
| CVE-2026-144413 | REJECT | MEDIUM | CVE 描述明确给出请求侧特征：未认证的 WooCommerce lost-password/customer_reset_password 流程会从 $_REQUEST 读取插件专属参数 `_wmep_email_2`，并将其作为攻击者可控的额外收件人。因此可用该参数作为高特异指纹，在 args/body/cookie 中匹配字面或 URL 编码的分隔符；因未提供具体端点与 PoC，置信度定为  / AND 至少需要 2 个子条件 |
| CVE-2026-144980 | SKIP | HIGH | 材料仅泛化描述 Movable Type Data API 的列表端点存在可观察差异/信息泄露，未给出具体端点路径、查询参数、请求体或 payload 指纹；依据规则不得猜测请求侧特征，也无法锚定具体端点或高特异 payload，故 SKIP。 |
| CVE-2026-147727 | SKIP | HIGH | 材料仅给出 REST 端点 `/modula/v2/gallery/{id}/upload/import-media-file` 及抽象参数名 `file`，未提供 PoC、请求方法、参数存放位置（query/body/JSON）、编码形态或具体文件路径载荷；因此无法在不猜测的前提下构造锚定端点且高特异的请求侧规则。合法请求也会访问同一端点，仅按路由或 method/content_type 拦截 |
| CVE-2026-149704 | SKIP | HIGH | 材料仅描述 wpeevent_plugin_orders 函数缺少 nonce 校验，可由攻击者构造伪造请求删除任意文章、页面或订单；未提供 PoC、请求参数名、HTTP 方法、端点路径或载荷格式，无法确定可锚定的请求侧特征，因此按规则要求输出 SKIP。 |
| CVE-2026-149718 | SKIP | HIGH | 描述只说明漏洞成因是 comment_post 钩子触发后，对不可信输入进行反序列化，因此导致 PHP 对象注入；但未提供 PoC、请求参数名、序列化载荷格式、请求体或查询串的具体特征。仅凭评论提交触发流程，无法唯一确定高特异的请求侧指纹；而且材料明确标注未采集到 PoC。按规则要求，不得猜测，必须输出 SKIP。 |
| CVE-2026-155723 | SKIP | HIGH | 材料仅说明 IBM Cloud Pak for Data 5.4.0 存在代码注入，可被平台管理员利用；没有提供具体端点、参数、请求体、请求头等请求侧特征，也没有 PoC 片段。无法构造锚定具体端点或高特异 Payload 指纹的规则，因此按规则输出 SKIP。 |
| CVE-2026-155818 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-155829 | RULE | HIGH | 材料明确给出了存在漏洞的 WebSocket 端点 /ws/lifetime，并说明只需建立并关闭一次 WebSocket 连接即可触发服务停止。因此，可以用“精确 URI + WebSocket Upgrade 头”这一指纹拦截未授权握手；测试中的正常请求不访问该端点，也不携带 WebSocket Upgrade 头，因此不会被规则命中。 |
| CVE-2026-155832 | SKIP | HIGH | 材料仅描述了 blockTemplates:link 动作及 uiSchemas 嵌套关联的角色/用户值，未提供具体 HTTP 端点、请求体字段结构或可锚定的 payload 指纹；缺少 PoC 片段，无法可靠构造命中攻击流量且不误伤正常请求的规则。 |
| CVE-2026-156441 | SKIP | HIGH | 给定材料只说明 Quantum CatDV Server 存在未认证创建管理员账户的漏洞，并给出第三方扫描器链接，未提供具体端点、请求方法、参数名或请求体特征；无法据此构造符合要求的、锚定端点的请求侧规则或测试请求。 |
| CVE-2026-156442 | SKIP | HIGH | The provided materials contain only generic descriptions and navigation/marketing text from the vendor and CISA pages. They contain no PoC payload, no vulnerable endpoint or parameter, and no request- |
| CVE-2026-157897 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-158145 | SKIP | HIGH | 材料仅披露了端点路径与参数名 cmd，PoC 片段未包含实际 HTTP 请求、参数位置（查询串或请求体）、编码形式或具体注入 payload。无法在不猜测的情况下确定高特异的请求侧特征及对应测试请求，因此不生成规则。 |
| CVE-2026-158150 | SKIP | HIGH | 材料仅提供 CVE 描述，未采集到 PoC 片段；虽提及 plugin_local_debug_set.cgi 与参数 localdebug，但无法确定该参数位于查询串还是请求体、其触发值形态及完整请求侧特征。按要求不得猜测，故输出 SKIP。 |
| CVE-2026-158151 | SKIP | HIGH | 材料只说明了端点 get_wan_type.cgi 和参数 uiname 可能触发空指针解引用，未提供 PoC 或实际请求片段，因此无法确定请求方法、参数编码形式及高特异 payload 指纹；按规则不得仅凭端点和参数名猜测，输出 SKIP。 |
| CVE-2026-158196 | SKIP | HIGH | 材料仅描述了 OpenPERouter operator 中 OLM 聚合 CRD 的授权缺陷：命名空间级用户被授予了特权集群资源的权限，攻击者需是已认证且具有命名空间编辑权限的用户，并通过 Kubernetes/OLM API 与节点级控制器交互触发。没有任何 PoC 片段说明具体的 HTTP 请求路径、查询串、请求体或头部特征，且这不是面向 HTTP 请求侧的轨迹，无法在给定的请求条件对象（u |
| CVE-2026-158241 | SKIP | HIGH | 材料仅描述了漏洞机理：攻击者向 POST /auth/forgot 提交伪造的 Referer 头，使重置链接指向攻击者控制的主机；材料未给出任何具体的 Referer 头取值、攻击者域名、PoC 载荷或合法域名白名单。若仅凭 POST /auth/forgot 与 Referer 头的存在编写规则，会命中携带正常 Referer 的合法密码重置请求，且无法可靠区分伪造与外站 Referer。由于 |
| CVE-2026-158251 | SKIP | HIGH | 给定材料仅描述漏洞原理：PVESDNAdmin 可创建带 shell 元字符的子网标识符，并在节点 ifupdown2 路由或 SNAT 行中被插值执行。材料未提供具体 API 端点、参数名、请求体格式或 PoC，无法在不猜测的情况下锚定请求侧特征或构造 attack 请求以命中并验证规则。 |
| CVE-2026-158257 | SKIP | HIGH | 材料仅包含漏洞描述，未采集到 PoC 或实际请求；无法确定 Cart::add() 的具体端点路径、请求方法、参数编码方式及负价调整字段的精确格式，因此不足以构造锚定具体端点或高特异 payload 的可靠规则。 |
| CVE-2026-158269 | SKIP | HIGH | 该漏洞位于 icedax 的 CDDBP 客户端处理逻辑中，即 process_cddb_titles() 在解析 CDDB/TOC 协议时对 DTITLE 行进行了无界 strcat。攻击者通过控制或拦截未加密的 CDDBP 服务器连接返回多次超长的 DTITLE 行来触发该漏洞；因此这属于客户端与 CDDBP 服务端之间的非 HTTP 协议响应解析问题，而非 HTTP 请求侧特征。现有材料没有 |
| CVE-2026-158271 | SKIP | HIGH | 材料仅描述漏洞位置与影响，未提供 Vue 模板注入的具体请求侧载荷、请求体格式或可区分的恶意特征。PATCH /api/settings/banner/1 是正常设置端点，/password/reset/{token} 是正常重置链接；仅凭描述无法在不误伤正常请求的情况下构造规则。 |
| CVE-2026-158278 | SKIP | HIGH | 材料仅说明该路由在响应中缺少 Content-Type/CSP 响应头，从而导致存储型/反射型 XSS，未提供 PoC 或可观测的请求侧特征（如具体 media 路径、查询参数、文件名或内容指纹）。仅按 /api/outstatic/media/* 路径拦截会误伤正常媒体请求，且无法区分恶意 HTML/SVG 与正常文件，因此不足以制定高特异性规则。 |
| CVE-2026-158293 | SKIP | HIGH | 材料描述的是 deflacue 本地库在处理 cue sheet 元数据（如 TITLE 字段的 $(...)）时，通过 subprocess.Popen(shell=True) 触发 OS 命令注入，属于本地文件/桌面工具漏洞，未给出任何 HTTP 端点、请求参数、请求体或可观测的请求侧指纹；且 PoC 片段未采集。无法在不猜测的前提下构造锚定具体端点或高特异 payload 的请求侧 comb |
| CVE-2026-158296 | SKIP | HIGH | 该漏洞是本地文件处理场景中的 eval 注入：攻击者只需提供恶意的 .h5 文件，caridac-geometries 库在服务端或桌面端加载该文件时，会在内部对 HDF5 属性执行 eval()。给定材料只有库源码中的位置、描述和修复提交，没有实际 HTTP 请求的 PoC，也没有攻击流量样本；因此，无法把载荷映射为 uri、args、body、header、cookie、method 或 co |
| CVE-2026-158298 | SKIP | HIGH | 材料仅描述了 ovos-tts-plugin-cotovia 在 get_tts() 中通过 subprocess.call(shell=True) 拼接待合成文本导致命令注入，但未提供任何 PoC 或请求侧信息：缺少 ovos-tts-server 的具体端点、HTTP 方法、参数名、请求体结构及可观测的请求指纹。虽然描述提到攻击者可在语音文本中包含 $() 或反引号，但仅凭这一点无法在不猜测端 |
| CVE-2026-158299 | SKIP | HIGH | 材料仅说明攻击者通过 IRC 私有消息发送 NATTRAVERSAL_DEXTRA 或 NATTRAVERSAL_DPLUS 及超大端口值触发异常，但未提供任何 HTTP 端点、参数名、请求体、头部或可确认的请求侧编码形态，且 PoC 未采集；无法在不猜测的前提下确定可锚定的请求侧特征。 |
| CVE-2026-158336 | SKIP | HIGH | 材料未提供任何请求侧证据：未采集到 PoC/证据片段，描述仅提及 signUp、signIn、currentUser、signUpInWorkspace 等抽象操作与 personalInviteToken，没有给出具体 HTTP 路径、查询串/请求体字段、头信息或 token 格式。该漏洞本质为多步、有状态的工作区邀请认领流程（注册未验证邮箱后从响应中获取 token 再兑换），无法依据描述确定 |
| CVE-2026-158339 | SKIP | HIGH | 该漏洞位于 NASA F Prime 飞控软件的 CFDP 协议接收路径，其请求侧输入是上行链路 CCSDS CFDP 二进制 PDU 中的 Metadata PDU 目的文件名字段，而非 HTTP 请求的 uri、args、body、header 或 cookie 字段。给定材料未提供可映射到 HTTP 请求侧的高特异性特征，而且未采集到 PoC 片段，因此无法依据材料构造可锚定端点或载荷指纹的 |
| CVE-2026-158533 | SKIP | HIGH | 材料仅说明漏洞位于 cstecgi.cgi 中的 setPasswordCfg 函数，且参数 admpass 存在栈溢出；但未提供任何 PoC、请求样本或溢出载荷特征，因此无法确定 HTTP 方法、参数位于查询串还是请求体、编码形态及高特异 payload 指纹。若仅按端点与参数名拦截，将误伤正常配置请求，不符合规则锚定要求。 |
| CVE-2026-158534 | SKIP | HIGH | 仅有 CVE 描述指出 /cgi-bin/cstecgi.cgi 的 getNtpCfg 函数及参数 server，未提供 PoC 或请求样本，无法确定实际调用方式（动作参数、请求体/查询串结构）及能区分攻击与正常 NTP 配置请求的高特异 payload 指纹；仅按端点或 method/content_type/参数名 server 拦截会误伤正常请求。 |
| CVE-2026-158535 | RULE | MEDIUM | 材料明确给出端点文件 cstecgi.cgi 与参数 topicurl，且漏洞为未认证即可调用管理主题；因此以 cstecgi.cgi 端点加 topicurl 参数作为请求侧锚点，同时覆盖查询串与表单体及其 URL 编码等号，不依赖未知的 topic 值或方法。 |
| CVE-2026-158537 | SKIP | HIGH | 现有材料只说明 Tenda FH1201 的 /bin/httpd 中 getwebuserpwd 函数在处理 mitPASSWORD 参数时存在认证不当（improper authentication），没有给出可访问的 HTTP 路径、请求方法、参数的位置（查询串或表单）、具体的绕过值或 payload 特征；GitHub 参考链接仅显示目录页面，也没有提供可用的 PoC 请求。因此，仅凭给出 |
| CVE-2026-158538 | SKIP | HIGH | 材料仅说明固件升级端点 /firmwareUpgrade_service/Demo 存在“缺失身份认证”，未提供 PoC、HTTP 方法、请求参数、认证头名称或可利用载荷，无法确定能区分攻击与正常请求的请求侧特征。仅凭路径拦截会连带阻断合法固件升级流量，不满足“锚定高特异攻击指纹”的要求。 |
| CVE-2026-158539 | SKIP | MEDIUM | 材料仅说明 /usr/sbin/goahead 中 sessionid 参数被篡改会导致认证缺失，并给出三个 CGI 端点名，但未提供 PoC 请求，因此无法确定 sessionid 实际出现在查询参数、cookie 还是请求头中，也无法确定绕过所需的特殊取值（如空值、特定值或格式）。仅凭端点和参数名做规则会误伤携带合法 sessionid 的正常请求，因此依据不足，不应猜测。 |
| CVE-2026-158540 | SKIP | MEDIUM | 材料仅给出端点 /goform/setWizard 以及参数 wifiSSID/wifiPwd 可导致栈缓冲区溢出，未提供任何实际 PoC 请求、payload 长度阈值、特殊字符或编码特征。仅按端点+参数名无法区分攻击与正常 Wi-Fi 配置请求，若强行构造 payload 指纹则属于猜测，故不足以确定请求侧特征。 |
| CVE-2026-158543 | SKIP | HIGH | 给定材料只有漏洞描述（TOTOLINK X6000R shttpd 的 setLanguageCfg 函数因 lang 参数触发的栈溢出），未采集到任何 PoC 或请求片段，因此无法确定请求路径、参数的位置或高特异性 payload 指纹；按照要求，不应为猜测请求侧特征而输出拦截规则。 |
| CVE-2026-158545 | SKIP | HIGH | 材料仅描述 TOTOLINK A950RG 固件中 /bin/cloudupdate_check 的 parse_upgserver_info 函数因 magicid/url 参数存在 OS 命令注入，并未提供任何 HTTP 请求侧特征（如触发该二进制函数的 Web 端点、请求方法、参数位置/编码形式或高特异 payload 指纹）。PoC/证据片段明确标注未采集到，无法在不猜测的前提下构造可锚定 |
| CVE-2026-158553 | SKIP | HIGH | 材料仅为 Open5GS PFCP 协议解析函数 ogs_pfcp_parse_msg 的资源未释放描述，未提供 PoC 或任何 HTTP 请求侧特征；PFCP 为二进制协议，无法从描述确定可被 NginxGuard 匹配的 uri/args/body/header 指纹，按要求不猜测，输出 SKIP。 |
| CVE-2026-158641 | SKIP | HIGH | 该漏洞是 insights-core 的本地提权问题：攻击者通过用户可控的 FUSE 文件系统操纵文件所有权和权限信息，在特权进程数据收集期间以 root 身份执行任意代码。整个过程属于本地系统行为，不涉及 HTTP 请求的路径、查询串、请求体、请求头或 Cookie 特征；提供的材料也没有 PoC 或请求侧指纹，因此无法据此构造锚定具体端点或高特异 payload 的 WAF 规则。 |
| CVE-2026-158774 | REJECT | MEDIUM | 描述明确指出 /start_telnet 端点存在未认证启用 telnet 的漏洞，可作为请求侧端点特征；因未提供 PoC，请求方法和参数未知，规则仅按该具体 URI 端点拦截。 / AND 至少需要 2 个子条件 |
| CVE-2026-158779 | SKIP | HIGH | 材料仅描述设备存在未更改的默认管理员凭据 (admin:smartgateways)，未提供登录端点的路径/参数名、请求体格式、认证流程或任何 PoC 请求片段，因此无法确定高特异的请求侧特征；且仅凭默认凭据进行登录属于通用认证行为，按规则要求不得按 method/content_type 或泛化路径猜测拦截。 |
| CVE-2026-158813 | REJECT | HIGH | 描述明确给出未认证配置修改端点 /management/config/alter，可锚定该具体管理端点，以 URI 前缀拦截。由于未采集到 PoC，无法确定请求方法和 body 编码格式，因此不添加 method/body 条件，避免猜测。 / AND 至少需要 2 个子条件 |
| CVE-2026-158819 | SKIP | HIGH | 材料中只有漏洞描述，没有采集到 PoC，也没有实际请求样本。虽然描述提到 POST /upload 路由和 JSON 文件导入，但没有给出上传请求的编码方式（multipart/form-data 还是 application/json）、请求体字段结构、JSON 架构或文件名特征，因此无法构造出既能命中攻击、又不会误伤管理员正常上传的请求侧指纹；并且该漏洞的核心是缺失授权，请求内容本身并不包含可 |
| CVE-2026-158825 | RULE | MEDIUM | 材料明确给出可利用端点 POST /__devtools/send 及 install-devtools 事件名，可将规则锚定到该开发端点与高特异事件字面量；因未采集到 PoC，事件字段格式未知，故置信度为中。 |
| CVE-2026-158876 | SKIP | HIGH | 该 CVE 描述的是 Go 库 go-json 中 JSON Path Get 方法对 null 值发生空指针解引用并触发 panic 的问题。材料未提供 PoC，也未提供可映射到 HTTP 请求侧的具体路径、参数、请求体或 header 指纹；仅能确定这与库内部调用相关，无法可靠构造并锚定请求侧规则。按规则，材料不足时必须输出 SKIP。 |
| CVE-2026-158879 | SKIP | HIGH | 材料仅说明 OAuth 第三方身份与既有账户之间通过未验证的邮箱进行关联，以及存在注册、登录、获取会话等通用流程；但没有提供可据此确定请求侧特征的 PoC、具体端点路径、参数名或可精确匹配的载荷指纹。因此，若仅凭 method、content_type 或泛化路径来编写规则，就会违反规则锚定要求，应当输出 SKIP。 |
| CVE-2026-158885 | SKIP | HIGH | 该漏洞存在于 Osmocom libosmo-sigtran 的 xua_to_msg() 中，触发方式是已动态注册为 ASP 的远程攻击者通过 M3UA DATA 消息携带大型合法 SCCP 载荷；这是 SCTP 上的电信信令协议交互，不是 HTTP 请求，并且材料未提供 PoC 或可映射到 NginxGuard 的 uri、args、body、header、cookie 等 HTTP 请求侧特 |
| CVE-2026-158888 | SKIP | HIGH | 材料只有漏洞概述，未提供 PoC 或请求侧特征，因此无法确定攻击请求的独有指纹：DNS 重绑定和缺失 Host/CORS 校验属于浏览器侧多请求交互，正常用户也会访问 /v1/workspaces/{id}/execute；如果只按该端点或 Host 头拦截，会错误拦截合法工作区操作。需要补充 PoC 中的恶意 Host/Origin 值或特定载荷后，才能生成规则。 |
| CVE-2026-158891 | SKIP | HIGH | 该 CVE 是 Atlas 桌面应用（Tauri webview）客户端渲染层的 XSS：knowledge.rs 的 sanitize_html 在移除 script 元素时保留了 on* 事件属性，攻击者需控制应用内打开的页面内容，再借无 CSP 的 webview 调用 read_file_content、byok_env_reveal 等 IPC 命令。这是本地客户端/渲染层问题，材料中没 |
| CVE-2026-158897 | RULE | MEDIUM | 描述明确给出具体写入端点 POST /api/strategies/code/save，并指出攻击通过 dunder（双下划线）属性链绕过 AST 黑名单后执行 Python 代码。可在该端点上用高特异 dunder 沙箱逃逸指纹匹配请求体，不依赖未给出的字段名或编码形态。因未采集到 PoC，置信度设为 MEDIUM。 |
| CVE-2026-158901 | SKIP | HIGH | 材料只描述了 permissive CORS、require_admin() 将任意调用者视为管理员，以及 /api/settings/mcp/test 可执行攻击者提供的 MCP server 命令；未采集到任何 PoC 或真实请求样本。跨域请求在请求侧与普通管理 API 调用相同，无法仅凭描述确定恶意 Origin 特征、settings 修改载荷或 MCP 命令注入的参数/请求体形态；按 m |
| CVE-2026-158933 | SKIP | HIGH | 材料仅描述了 Next Developer Portal 中 AsciiDoc/Markdown 页面的存储型 XSS 漏洞，涉及 raw HTML passthrough 与 onerror handler，但未提供 PoC、具体管理端点、请求方法、参数名、内容类型或原始请求负载格式。无法在不猜测的前提下锚定具体端点或高特异性请求侧指纹；仅凭内容类型或泛化路径也不符合规则要求。 |
| CVE-2026-158941 | SKIP | HIGH | 漏洞位于 Janus AudioBridge 插件的 WebRTC 媒体处理逻辑（janus_audiobridge_participant_denoise），触发条件是房间低于 48 kHz 且启用 denoise 时发送 60 ms 或 120 ms 的 Opus RTP 包，并非 HTTP 请求侧特征。材料未提供 PoC 或可锚定的 HTTP 端点与 payload 指纹，无法用给定的 HT |
| CVE-2026-158942 | SKIP | HIGH | 该漏洞位于客户端 @wterm/dom 的 handlePaste() 剪贴板粘贴处理逻辑，触发条件是攻击者能控制剪贴板内容并嵌入 ESC[201~ 与回车以提前结束 bracketed paste；现有材料未提供任何 HTTP 请求侧特征或 PoC 片段，无法确定 args/body/header 等请求侧指纹，因此不应生成规则。 |
| CVE-2026-158943 | SKIP | HIGH | 材料仅描述 viewer server 未校验 Host 头导致的 DNS rebinding 漏洞，未提供具体请求路径、Host 值、查询参数、请求体或 PoC。攻击依赖恶意域名解析至 127.0.0.1，Host 头本身可为任意域名，无法形成高特异性的请求侧规则锚点；按规则不得仅凭 method/content_type 或泛化路径拦截，因此输出 SKIP。 |
| CVE-2026-158944 | SKIP | HIGH | 该 CVE 是 Mercury Agent 本地权限管理器（PermissionManager.checkShellCommand()）中的 OS 命令注入问题：攻击者通过串联 shell 片段绕过审批检查；该问题属于本地工具调用逻辑缺陷，并非由 HTTP 请求侧特征触发。材料没有提供任何可观察的 HTTP 端点、参数、请求体或命令注入 payload 指纹，且 PoC/证据片段未采集到。若仅根据 |
| CVE-2026-158947 | SKIP | HIGH | 该漏洞位于 CocoIndex 的 Postgres/SQLite 目标连接器在拼接 table_name、pg_schema_name 或列名等标识符时的引号转义缺陷，属于库调用侧（table_target()/declare_table_target()/mount_table_target()）的标识符注入，并非 HTTP 请求可直接观测的特征；且未采集到 PoC，无法从材料确定 URI、a |
| CVE-2026-158948 | SKIP | HIGH | CVE 描述的是本地 TypeScript 应用 Rowboat 中 extractCommandNames() 的命令允许列表绕过（用单个 & 分隔符串联命令），属于 agent 本地命令执行层面的缺陷，与 HTTP 请求的 uri/args/body/header/cookie 等特征无关；材料未提供 PoC，且没有采集到任何请求侧特征，无法在不猜测的前提下构造锚定端点或高特异 payload |
| CVE-2026-158949 | RULE | MEDIUM | The CVE description identifies the vulnerable serve_spa fallback route and states that requests containing literal or percent-encoded .. segments can read .env and .session_secret files. Because no Po |
| CVE-2026-158950 | SKIP | HIGH | 该 CVE 是 smallvec 库 bincode 反序列化实现中的内存分配缺陷，触发条件是 9 字节输入中编码了超大长度（如 u64::MAX 或 1 GiB），属于库层或二进制格式层面的问题。材料未提供任何 HTTP 端点、请求方法、参数名、Content-Type 或可锚定的请求侧 payload 指纹；未采集到 PoC 片段，因此无法在不猜测的情况下构造命中的 WAF 规则及 attac |
| CVE-2026-158951 | SKIP | HIGH | 描述显示该漏洞取决于服务端对 Bearer token scope 的授权校验缺失，请求侧没有可用于区分合法请求与越权请求的固定特征；合法的 chat-scoped token 与受限 token 都可以请求 /api/email/list、/send、/delete/{uid}，仅凭路径或方法拦截会误伤正常用户。同时材料未提供 PoC 或可锚定的高特异 payload 指纹，因此无法构造满足要求 |
| CVE-2026-158952 | SKIP | HIGH | 该漏洞属于 protoc-gen-validate 的 Java 代码生成器在处理 string 规则值以及 Any 类型 URL 时缺乏 Java 字符串字面量的安全转义，攻击者需要通过构造 .proto schema 触发代码注入；该漏洞的入口是构建期 proto 编译链，并非 HTTP 请求路径、查询串、请求体或 Cookie 等请求侧特征。材料未提供 PoC 和任何请求侧 payload  |
| CVE-2026-158953 | SKIP | HIGH | 该漏洞是 protoc-gen-validate 在 Python 运行时校验器中对 .proto schema 规则值调用 exec() 导致的代码注入，其影响发生在编译/代码生成和本地 validate() 调用阶段，并不属于 HTTP 请求处理侧的特征。给定材料没有提供任何可映射到 uri、args、body、header 或 cookie 的请求侧特征，也没有 PoC，因此无法在不猜测的前 |
| CVE-2026-158974 | SKIP | HIGH | 该漏洞源于 Coraza 3.9.0 之前版本的 multipart 解析器：它在写入 FILES 等集合时，把键写成了空字符串而不是字段名，导致运维方按字段名设置的键控规则静默失效。根因在 WAF 引擎内部，无法靠单个请求中的固定指纹唯一识别。CVE 描述只给出攻击者可任意选择的文件名示例 shell.php，没有具体端点、字段名、上传路径或 PoC，也无法提供固定的 multipart 报文特 |
| CVE-2026-158983 | SKIP | HIGH | 仅凭描述无法确定请求侧可区分特征。漏洞本质是 miniserv 对已认证本地用户的 sudo 权限检查缺失，攻击者使用自身密码通过 /pam_login.cgi 或 localauth 正常登录即可获得 root 会话；其登录请求与合法用户登录在 HTTP 层面没有可观测差异，且材料未提供 PoC、特定参数或 payload 指纹。若仅按 /pam_login.cgi 或 method/conte |
| CVE-2026-158987 | REJECT | MEDIUM | 描述明确指出：未认证攻击者通过 /?ws WebSocket 发送命令消息。该端点路径与 WebSocket 升级头组合可作为请求侧特征；由于缺少具体命令消息载荷，规则定位到 /?ws 的 WebSocket 握手。 / eq 值过短 |
| CVE-2026-159152 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-159153 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-159174 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-159443 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-159562 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-159564 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-16995 | SKIP | LOW | 材料仅有描述: IBM Security Verify Access 10.0-10.0.9.4 IF001 与 IBM Verify Identity Access 11.0-11.0.3.2 IF001 Appliance 存在 Java 对象不安全反序列化导致远程代码执行。未提供 PoC、受影响端点、参数名、序列化格式特征或请求侧指纹, 无法锚定具体端点或高特异 payload 指纹; 按规 |
| CVE-2026-17127 | SKIP | HIGH | 给定材料只描述了远程已认证攻击者因用户提供 URL 校验不当而获取内部网络服务敏感信息；材料既没有提供受影响的具体端点、URL 参数名，也没有提供 payload、编码形式或请求方法等可用于构造请求侧规则的特征，因此无法锚定具体的端点或高特异性的 payload 指纹。 |
| CVE-2026-17205 | SKIP | HIGH | 材料仅包含 CVE 描述与参考链接，未提供 PoC、请求片段或端点/参数/证书处理细节，无法确定请求侧特征，按规则不得猜测。 |
| CVE-2026-32274 | SKIP | HIGH | 该漏洞位于 Black 的本地命令行工具中：攻击者通过控制 Black 的 --python-cell-magics 参数，使程序在生成缓存文件名时未对参数值进行清理，从而把缓存文件写到任意文件系统路径（涉及本地文件写入和 CLI 参数注入）。该漏洞不涉及 HTTP 请求路径、查询串、请求体、请求头或 Cookie 等可由 WAF 检查的请求侧特征，材料中也没有提供 PoC 或请求指纹，因此无法据 |
| CVE-2026-37171 | SKIP | HIGH | CVE 描述只提到多租户隔离缺失这一概念性缺陷，未给出具体端点、参数或请求侧特征；PoC/证据片段也未采集到，因此无法在不猜测的情况下构造锚定具体端点或高特异 payload 的请求条件规则。 |
| CVE-2026-55555 | SKIP | HIGH | 材料只有 CVE 描述，PoC/证据片段未采集到。该漏洞是 Dompdf PHP 库在服务端处理 HTML 和 CSS @font-face 时存在的文件存在性侧信道漏洞；描述只给出泛化条件“请求允许提交未过滤 HTML”和“重复引用 file:// 本地文件”，没有给出具体 HTTP 端点、参数名、Content-Type 或可高特异识别的请求侧 payload 指纹。若只按 body 包含 f |
| CVE-2026-6054 | SKIP | HIGH | 材料仅有 IBM Concert 的泛化描述（外部输入未正确中和导致代码段语法/行为被修改），未提供受影响端点、参数、请求头或 PoC 载荷片段，无法确定可锚定的请求侧特征；按规则不得猜测。 |
| CVE-2026-97021 | SKIP | HIGH | 给定材料未提供 PoC 或请求片段，未说明触发 SQL 注入的具体端点、author_id 的提交位置（查询串、POST body 或 AJAX 请求）、nonce 参数名及请求格式，也未给出高特异 payload 指纹。仅凭 author_id 参数名或插件名称会构成泛化猜测，无法满足锚定具体端点或高特异 payload 的要求。 |

> 草稿仅写入 report/llm/2026-12-24/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
