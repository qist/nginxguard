# LLM 旁路转换报告 2026-12-28

模型: `kilo-auto/free` | 本轮处理 6 条 | 当日累计 78 条 | 当日草稿 5 条 | 队列剩余 0 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2023-54431 | SKIP | HIGH | No PoC or request-side evidence available. The description identifies the vulnerable field (deploy_id) and endpoint (deploy request upload) but does not specify the HTTP method, URL path, content type |
| CVE-2026-141674 | SKIP | HIGH | 该 CVE 描述为 Microsoft PowerShell 本地安全功能绕过漏洞，属于客户端/本地提权类漏洞，不涉及 HTTP 请求侧特征。无 PoC 片段，无法确定任何可锚定的 Web 请求特征（URI、参数、请求体等），不满足生成 WAF 规则的前提条件。 |
| CVE-2026-142658 | SKIP | HIGH | CVE-2026-142658 描述仅提及 PowerShell 输入验证不当导致远程代码执行，未采集到任何 PoC 或请求侧特征片段。无法确定具体的 HTTP 端点、请求参数、请求体或头部等网络层攻击特征，不满足生成规则的前提条件。 |
| CVE-2026-142659 | SKIP | HIGH | CVE-2026-142659 描述的是 Microsoft PowerShell 中的 TOCTOU 竞态条件漏洞，属于本地/网络授权攻击者提权场景。没有 PoC 或请求侧特征可供提取，且该漏洞并非通过 HTTP 请求触发的 Web 漏洞，无法构造 WAF 规则。 |
| CVE-2026-142733 | SKIP | LOW | The provided material only describes a SQL Server privilege-elevation issue and contains no HTTP request-side endpoint, payload, or protocol fingerprint that can be safely anchored in an NginxGuard WA |
| CVE-2026-142755 | SKIP | LOW | The provided material only describes a generic SQL injection in SQL Server with no request-side endpoint, parameter, or payload fingerprint, so a safe anchored WAF rule cannot be derived. |
| CVE-2026-142756 | SKIP | LOW | 仅提供通用 SQL Server SQL 注入描述，未给出受影响端点、请求参数、payload 或网络请求特征，无法构造具体 WAF 规则。 |
| CVE-2026-160136 | SKIP | LOW | The provided material only states missing authentication in an Extension Management API but does not identify the endpoint, HTTP method, parameters, or request-side payload needed to build a safe WAF  |
| CVE-2026-160145 | SKIP | LOW | The provided material only states that manipulating the uid argument in routes/users.js updateOneByID causes an authorization bypass, but it does not identify the HTTP method, endpoint, parameter loca |
| CVE-2026-160147 | SKIP | LOW | 仅描述了受影响文件 profileParentProcess.php 和参数 pIC 可导致 SQL 注入，但未提供 PoC、请求方法、参数位置（query/body）、编码方式或具体 payload 指纹，无法可靠构造请求侧 WAF 规则。 |
| CVE-2026-160149 | SKIP | LOW | The description only identifies a hard-coded JWT signing key in service/api/db.py and does not provide a request endpoint, parameter, or payload fingerprint that can be reliably matched by a WAF rule. |
| CVE-2026-160150 | SKIP | HIGH | The CVE describes a hard-coded SECRET_KEY in FastAPI-boilerplate configuration, not a request-side exploit with a identifiable endpoint or payload fingerprint. No PoC or request feature is available,  |
| CVE-2026-160151 | SKIP | LOW | The description only states a hard-coded JWT cryptographic key in webterminal/settings.py; no endpoint, request parameter, payload fingerprint, or exploit request-side behavior is provided, so a WAF r |
| CVE-2026-160152 | SKIP | HIGH | The CVE describes a hard-coded JWT cryptographic key in the backend authentication module, but no request endpoint, token format, or payload fingerprint is provided. A WAF cannot reliably detect forge |
| CVE-2026-160153 | SKIP | LOW | The provided material only states a hard-coded cryptographic key weakness in application.properties and does not identify a concrete HTTP endpoint, request parameter, or payload fingerprint that a WAF |
| CVE-2026-160154 | SKIP | LOW | The CVE description only identifies a hard-coded JWT cryptographic key in a configuration file and does not provide a concrete HTTP endpoint, request parameter, token format, or other request-side fin |
| CVE-2026-160155 | SKIP | LOW | The CVE describes a hard-coded cryptographic key in core/auth.py, but no request-side endpoint, payload, or authentication token format is provided, so a WAF rule cannot be safely anchored. |
| CVE-2026-160156 | SKIP | LOW | 仅描述 application.yml 中 JWT 认证使用硬编码密钥，未提供受影响端点、请求格式、密钥值或可利用的请求侧特征；无法构造具体 WAF 规则。 |
| CVE-2026-160157 | SKIP | LOW | 仅描述 JWTUtil 使用硬编码加密密钥，未提供受影响端点、请求参数、JWT 格式或可稳定锚定的请求侧特征；无法构造不误伤的 WAF 规则。 |
| CVE-2026-160158 | SKIP | LOW | The description only states a hard-coded cryptographic key in JWT authentication; no endpoint, request format, token location, or concrete payload fingerprint is provided, so a request-side WAF rule c |
| CVE-2026-160159 | SKIP | LOW | The CVE describes a hard-coded cryptographic key in application.properties, but no affected endpoint, request parameters, or payload fingerprint are provided, so a request-side WAF rule cannot be safe |
| CVE-2026-160160 | SKIP | LOW | 仅描述为 JWT 认证中间件使用硬编码密钥，未提供受影响端点、请求参数或可稳定识别的 payload 指纹，无法构造请求侧 WAF 规则。 |
| CVE-2026-160161 | SKIP | LOW | CVE describes a hard-coded cryptographic key in core/config.py, with no request-side endpoint, payload, or HTTP feature provided; WAF cannot safely identify malicious requests from this material. |
| CVE-2026-160162 | SKIP | HIGH | The CVE only states a hard-coded cryptographic key in src/config/settings.py with no request-side endpoint, payload, or exploit details, so a specific WAF rule cannot be safely derived. |
| CVE-2026-160163 | SKIP | LOW | CVE 描述仅说明 .env_example/auth 组件存在硬编码加密密钥，未提供可识别的 HTTP 端点、请求参数、payload 或请求侧特征，无法构造 WAF 规则。 |
| CVE-2026-160164 | SKIP | LOW | Provided materials only describe a hard-coded JWT secret issue in go-eagle; they do not specify a concrete HTTP endpoint, request parameter, or payload fingerprint that a WAF rule can safely anchor on |
| CVE-2026-160165 | SKIP | LOW | 仅描述为 JWT 认证使用硬编码加密密钥，未提供受影响端点、请求参数或可锚定的 payload 指纹；无法构造不误伤的 WAF 规则。 |
| CVE-2026-160166 | SKIP | LOW | The provided material only states that a hard-coded cryptographic key exists in the JWT authentication middleware configuration sample. It does not identify a concrete endpoint, request parameter, JWT |
| CVE-2026-160167 | SKIP | LOW | The CVE describes a hard-coded cryptographic key in a server-side utility class, but no endpoint, request parameter, payload, or other request-side feature is provided to anchor a WAF rule. |
| CVE-2026-160168 | SKIP | LOW | CVE describes a hard-coded JWT cryptographic key in .env.production, but no specific endpoint, request parameter, or payload fingerprint is provided to anchor a WAF rule. Forging a JWT is a client-sid |
| CVE-2026-160177 | SKIP | LOW | The provided material only describes a missing-authentication issue in a Monte Carlo Slave TCP Dispatch Listener and does not identify any HTTP endpoint, request method, path, query, body, header, or  |
| CVE-2026-160179 | SKIP | LOW | No PoC or HTTP request-side details are available; the description only identifies an internal Variable Server function and heap overflow, so a specific endpoint or payload fingerprint cannot be deter |
| CVE-2026-160183 | SKIP | LOW | The provided material only states that validate_command in shell_engine.py is vulnerable to OS command injection, but it does not identify the HTTP endpoint, request parameters, payload syntax, or any |
| CVE-2026-160184 | SKIP | LOW | The provided material only identifies the affected backend script and argument name, but does not include the HTTP endpoint, request method, parameter encoding, or payload fingerprint needed to build  |
| CVE-2026-160188 | SKIP | LOW | CVE 描述仅说明 routerEngine 存在 missing authentication，未提供受影响端点、请求方法、参数或 payload 指纹；无法在不猜测的情况下构造 WAF 规则。 |
| CVE-2026-160196 | SKIP | HIGH | CVE 描述仅提及 Terminal Mux WebSocket 组件的 terminalMuxHandler 函数存在授权缺失，但未提供 PoC 或请求侧特征。无法确定具体的 URI 路径、请求参数或 payload 指纹。WebSocket 升级请求的握手特征也无法从描述中可靠推断，不满足规则编写要求。 |
| CVE-2026-160242 | SKIP | HIGH | 该漏洞存在于 GOLiFE CARE X 的 BLE 固件命令处理程序中，属于本地蓝牙协议层面的越界写入漏洞，不涉及 HTTP/Web 请求侧特征。无 PoC 片段，且攻击向量是 BLE 本地通信而非 Web 请求，无法构造有效的 Nginx WAF 规则。 |
| CVE-2026-160246 | SKIP | LOW | 仅描述指出 studentlogin.php 的 uname 参数存在 SQL 注入，但未提供请求方法、具体 payload、编码形式或注入语法，无法在不猜测的情况下构造高特异且可验证的 WAF 规则。 |
| CVE-2026-160247 | SKIP | HIGH | No PoC or request-side payload details were provided. Only the affected file (viewletter.php) and manipulated argument (ID) are known, which is insufficient to define a precise, non-overblocking WAF r |
| CVE-2026-160314 | SKIP | LOW | The description identifies the affected login endpoint but does not provide the default username/password values or any request-side payload fingerprint, so a precise WAF rule cannot be derived withou |
| CVE-2026-160390 | SKIP | LOW | Only the CVE description is available; no PoC or request-side endpoint, parameter, or payload details are provided, so a specific WAF rule cannot be anchored without guessing. |
| CVE-2026-160391 | SKIP | HIGH | CVE-2026-160391 concerns a local asdf CLI path traversal triggered by a malicious .tool-versions file and os.RemoveAll(); the provided material contains no HTTP endpoint, request parameter, or web-fac |
| CVE-2026-160392 | SKIP | MEDIUM | The advisory only states that forged encrypted file ids are requested through an anonymous DownloadPublic endpoint, but it does not provide the concrete route, parameter format, or request-side finger |
| CVE-2026-160393 | SKIP | LOW | The description identifies a stored XSS via client-supplied Content-Type in FileController.cs, but no request endpoint, upload parameter, or concrete payload fingerprint is provided, so a WAF rule can |
| CVE-2026-160395 | SKIP | HIGH | 该漏洞是 Cronicle 服务端 job log 处理中的符号链接竞争条件(symlink following)导致的权限提升。攻击向量发生在文件系统层面——攻击者需要已有本地访问权限将 world-writable 的 JOB_LOG 文件替换为符号链接,属于本地攻击场景。没有 PoC 或证据片段,且无法从描述中确定任何可靠的 HTTP 请求侧特征(特定端点、payload 指纹等),因此无法 |
| CVE-2026-160396 | SKIP | HIGH | The vulnerability is in a local agent bash tool's git grep auto-approval logic and repository-controlled filenames, not an HTTP request feature that NginxGuard can inspect. |
| CVE-2026-160397 | SKIP | MEDIUM | The material only describes a library-level memory exhaustion issue in expr-lang builtins (toJSON, string, flatten) and provides no HTTP endpoint, request parameter, or concrete payload fingerprint th |
| CVE-2026-160412 | SKIP | MEDIUM | 仅凭描述无法确定触发漏洞的 HTTP 端点、请求方法、参数名或 callbackURL 的精确编码形态，无法构造可靠且不误报的 WAF 规则。 |
| CVE-2026-160413 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-160414 | SKIP | HIGH | No PoC or request-level evidence available. The vulnerability is a server-side authentication logic flaw (using contact email as both username and password). The login endpoint (/app/login) is a stand |
| CVE-2026-160417 | SKIP | MEDIUM | The material only describes a library-level improper HMAC-SHA1 signature verification issue and does not identify a concrete HTTP endpoint, request parameter, or sufficiently specific request-side pay |
| CVE-2026-160420 | SKIP | LOW | The provided material only describes a SoapyRemote protocol-level integer underflow triggered by a client-supplied stream MTU in setupStream. No HTTP request path, method, headers, body, or other WAF- |
| CVE-2026-160421 | SKIP | HIGH | The provided material only describes a SoapyRemote protocol-level setupStream request with an empty channel list; it does not identify an HTTP endpoint, method, path, query, body, header, or other req |
| CVE-2026-160445 | SKIP | HIGH | The description identifies the vulnerable endpoint and method, but it does not provide a concrete request body, parameter names, or the exact empty/sample password payload needed to distinguish malici |
| CVE-2026-160446 | SKIP | MEDIUM | The CVE description identifies the vulnerable endpoint /payment/result/{payer} and the Robokassa signature bypass, but provides no request method, parameter names, payload format, or other request-sid |
| CVE-2026-160449 | SKIP | LOW | The provided material describes the vulnerability and affected function but does not include a request-side endpoint, method, parameter, or payload fingerprint needed to build a safe WAF rule. |
| CVE-2026-160550 | RULE | MEDIUM | The advisory identifies two Ladle routes and states attackers use '../' traversal sequences through them to read files outside the webroot. |
| CVE-2026-160551 | SKIP | MEDIUM | CVE 描述仅说明 function/api.php 和 function/postshare.php 存在认证绕过（islogin() 执行后未终止），但未提供 PoC 或请求片段，无法确定攻击请求的具体参数名、参数值或 payload 指纹。仅凭端点路径拦截会误杀所有合法用户对这些接口的正常访问，违反规则必须锚定具体端点或高特异 payload 指纹的要求。 |
| CVE-2026-160552 | RULE | MEDIUM | Anchors the vulnerable tags.php endpoint and detects a quote (literal or URL-encoded) in the tag GET parameter, which is needed to break out of the unsanitized SQLite LIKE string clause. |
| CVE-2026-160553 | SKIP | MEDIUM | The provided material only describes the vulnerability conceptually and does not include a PoC or concrete request-side fingerprint such as endpoint, method, parameters, or payload shape needed to bui |
| CVE-2026-160554 | SKIP | LOW | The advisory only identifies the vulnerable endpoint and parameter names; no PoC or concrete malicious request-side payload fingerprint is available, so a precise WAF rule cannot be created without gu |
| CVE-2026-160555 | REJECT | MEDIUM | CVE描述明确给出端点 /api/addport、注入参数 username/password、以及注入载体为 shell 元字符。虽无PoC,但描述足以确定请求侧特征:POST到/api/addport且username或password含shell元字符。 / normal 测试请求被规则误命中 |
| CVE-2026-160556 | RULE | HIGH | 描述明确给出端点 /remove、方法 POST、参数名 file，以及攻击载荷特征 ../ 序列。虽无完整 PoC，但请求侧特征（端点、方法、参数名、payload 模式）均已在描述中充分说明，足以构建高特异性规则。 |
| CVE-2026-160558 | RULE | MEDIUM | The advisory identifies htdocs/proxy.php and a double-encoded file: URL bypass. The rule anchors on /proxy.php and detects file-scheme URLs in the raw query string, including literal and single/double |
| CVE-2026-160560 | RULE | MEDIUM | The advisory identifies a concrete vulnerable endpoint and method: POST /api/password/:id. A WAF virtual patch can block requests to that specific endpoint. No request-body fingerprint is provided, so |
| CVE-2026-160562 | SKIP | LOW | The provided material describes a stored XSS triggered by importing a crafted archive in the SiYuan desktop app, but it does not identify an HTTP request endpoint, parameter, or request-side payload f |
| CVE-2026-160567 | SKIP | HIGH | The vulnerability is a missing authentication check on endpoints /mcp, /sse, /messages, and /ui/api. No PoC or request-side evidence was collected. Without knowing the specific request payloads, heade |
| CVE-2026-160569 | SKIP | LOW | The vulnerability is an unsafe yaml.load() of a ParallelWaveGAN vocoder config.yml inside ESPnet when loading a crafted vocoder bundle through Text2Speech. The provided material does not identify any  |
| CVE-2026-160570 | SKIP | LOW | 仅凭描述无法确定具体的 bypass exemption 端点或可稳定命中的请求侧指纹；通用拦截 dot segments、重复斜杠或编码点斜杠会过于宽泛且未锚定具体端点。 |
| CVE-2026-160573 | SKIP | LOW | The vulnerability is triggered by attacker-controlled serialized Java objects written directly into the backing Redis instance used by Solon cache/session state, not by a identifiable HTTP request end |
| CVE-2026-160574 | SKIP | LOW | The advisory describes a library-level uncontrolled recursion in Seroval parseAsync/serializeAsync/toJSONAsync, but no concrete HTTP endpoint, request parameter, or payload fingerprint is provided. A  |
| CVE-2026-160575 | SKIP | LOW | 描述仅说明漏洞位于 POST /merge 且与未校验的 coverage file paths 有关，但未提供请求体字段名、参数结构或可锚定的 payload 指纹；仅按端点或泛化路径拦截会误伤正常 merge 请求。 |
| CVE-2026-160577 | SKIP | HIGH | The description identifies the vulnerability class and impact but does not provide the exact admin API endpoint, HTTP method, parameter names, or request payload encoding needed to anchor a specific W |
| CVE-2026-160578 | SKIP | HIGH | The vulnerability is in NASA CryptoLib's telecommand processing library, not an HTTP request-handling endpoint; no request-side feature or payload fingerprint is available to anchor a WAF rule. |
| CVE-2026-160579 | SKIP | HIGH | CVE-2026-160579 is a cryptographic implementation vulnerability in NASA CryptoLib's Crypto_increment() function involving AES-GCM nonce reuse via IV counter rollover. This is a library-level flaw in C |
| CVE-2026-160581 | SKIP | LOW | No PoC or request-side details are provided. The issue is an authorization flaw in LimeSurvey survey group reassignment, and the available description does not define a unique HTTP endpoint, payload,  |
| CVE-2026-160583 | SKIP | LOW | 仅凭 CVE 描述无法确定受影响 HTTP 端点、请求方法、参数名或可稳定锚定的 payload 指纹；handler 名称 saveChanges/removeSite/addWebsite 不足以构造可靠 WAF 规则。 |
| CVE-2026-160584 | SKIP | HIGH | The vulnerability is in a local ECC hook script (mcp-health-check.js) triggered by MCP server names and prompt injection, with no identifiable HTTP request endpoint or request-side payload fingerprint |

> 草稿仅写入 report/llm/2026-12-28/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
