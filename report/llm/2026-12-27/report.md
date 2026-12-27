# LLM 旁路转换报告 2026-12-27

模型: `kilo-auto/free` | 本轮处理 8 条 | 当日累计 56 条 | 当日草稿 7 条 | 队列剩余 78 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2023-54430 | SKIP | HIGH | This is a client-side library TLS validation defect in the EventSource constructor, not an HTTP request pattern that a WAF can reliably identify or block. |
| CVE-2026-160075 | SKIP | LOW | 仅描述指出参数 __TABLE__.user_type 可导致授权错误，但未提供 PoC、请求路径、HTTP 方法、参数位置或具体 payload，无法确定稳定且高特异的请求侧匹配特征，避免误拦截。 |
| CVE-2026-160076 | SKIP | LOW | 仅描述了 ThinkCMF 安装组件中 sp_create_db_config 的 dbprefix 参数可导致代码注入，但未提供请求端点、HTTP 方法、参数位置或具体 payload 指纹，无法构造高特异且安全的 WAF 规则。 |
| CVE-2026-160078 | SKIP | LOW | The provided materials identify affected PHP functions and the manipulated 'key' argument, but they do not include a concrete HTTP endpoint, request method, parameter name/location, or payload fingerp |
| CVE-2026-160082 | SKIP | HIGH | This vulnerability is in the Go pgx PostgreSQL driver's TLS certificate host validation during database connection setup, not an HTTP request-handling endpoint or request payload. The provided materia |
| CVE-2026-160083 | SKIP | LOW | The provided materials describe the vulnerability and mention the moyasar_callback endpoint, but do not include the exact HTTP route, parameter names, or request payload needed to distinguish maliciou |
| CVE-2026-160085 | REJECT | MEDIUM | The vulnerability is in Portainer's container recreate handler. A WAF can mitigate by blocking POST requests to the specific container recreate endpoint, which is anchored by path and method rather th / attack 与 normal 测试请求完全相同 |
| CVE-2026-160086 | RULE | HIGH | authentik outpost 路径穿越绕过 (HIGH): 锚定 /outpost.goauthentik.io 前缀 + uri 含 .. 或 %2e%2e 编码残留, 特异度高 |
| CVE-2026-160087 | SKIP | LOW | The provided materials describe the vulnerability at a high level but do not expose a concrete request-side endpoint, parameter, or payload fingerprint that can be safely anchored in a WAF rule. |
| CVE-2026-160088 | SKIP | HIGH | The vulnerability is an authentication-logic flaw in AppleStrategy.readProfile() that trusts an unsigned email field. The provided material does not define a request-side payload fingerprint that dist |
| CVE-2026-160089 | SKIP | HIGH | The provided material describes a heap buffer over-read in the CharLS JPEG-LS decoding library triggered by crafted JPEG-LS files. It does not identify any HTTP endpoint, request parameter, upload fie |
| CVE-2026-160090 | SKIP | HIGH | This is an authorization/permission-check vulnerability (CWE-863). The flaw is that createDeploymentRule() and editDeploymentRule() only verify group write permission instead of per-computer deploy pe |
| CVE-2026-160094 | REJECT | MEDIUM | The described denial of service is triggered by a WebSocket upgrade request to an invalid stream path such as /. The rule anchors the request to the exact root path and requires a WebSocket upgrade he / eq 值过短 |
| CVE-2026-160095 | SKIP | HIGH | The vulnerability is in RTMP binary command parsing, not an HTTP request path or payload that NginxGuard HTTP conditions can reliably identify. The provided material does not define an HTTP endpoint o |
| CVE-2026-160098 | SKIP | HIGH | The issue is an authorization-resolution logic flaw in FastSchema's AuthService.GetPermission(), not a request-side payload or endpoint signature that a WAF can reliably distinguish. The provided mate |
| CVE-2026-160101 | SKIP | HIGH | The provided materials describe the vulnerable function and the affected parameters, but they do not include the HTTP route, request method, content type, or exact serialized request format needed to  |
| CVE-2026-160105 | SKIP | HIGH | The provided material does not specify the exact request endpoint or a deterministic request-side payload fingerprint for the password-reset flow. Host-header poisoning depends on the deployment's can |
| CVE-2026-160106 | SKIP | LOW | The provided material describes an SSRF in OpenStatus monitor creation/checking but does not expose a concrete HTTP request path, parameter name, or high-specificity payload fingerprint that can be sa |
| CVE-2026-160117 | RULE | MEDIUM | cloudcmd move/copy 路径穿越 (MEDIUM): PUT /api/v1/(move/copy) 且 body 含 ../ 或编码形态, 锚定端点与载荷 |
| CVE-2026-160120 | SKIP | HIGH | xiu 管理 API 缺失认证: /api/kick_off_client 与 /api/start_relay_stream 正常管理面同样调用, 缺少调用方身份区分会误伤合法管理请求 |
| CVE-2026-160121 | SKIP | HIGH | 提供的材料只说明漏洞由针对文件服务路由的重复 Range 请求触发，但未给出可锚定的具体端点、路径模式或高特异 payload 指纹；无法在不猜测的情况下构造安全的 WAF 规则。 |
| CVE-2026-160125 | REJECT | MEDIUM | The described trigger is a request body containing a large run of CRLF pairs sent to any route behind shield.middleware(). The rule anchors on that high-specific payload fingerprint rather than a gene / AND 至少需要 2 个子条件 |
| CVE-2026-160126 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-160127 | SKIP | MEDIUM | The CVE is a missing authorization (broken access control) vulnerability in UserApiKeyController. The PoC/reference snippets are truncated GitHub page navigations and do not reveal the exact API endpo |
| CVE-2026-160128 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-160176 | SKIP | MEDIUM | The CVE description identifies the vulnerable function (mydlink_set_hostname in aoni_ipc) and the vulnerability type (OS command injection), but the provided PoC/evidence only contains a GitHub reposi |
| CVE-2026-160180 | SKIP | HIGH | The CVE describes an authentication bypass via session exception path in Linksys E5600's mod_session component. However, the provided PoC evidence is insufficient: the GitHub page only shows a directo |
| CVE-2026-160185 | SKIP | MEDIUM | The vulnerability is an OS command injection in the backend shell script /bin/v-change-web-domain-ftp-path via the ftp_path argument. The provided materials (CVE description, commit metadata, PR title |
| CVE-2026-160189 | SKIP | HIGH | CVE描述仅提及PruvaSoft Apinizer API GW中存在密码学签名验证不当导致认证绕过，但未提供PoC、具体端点路径、请求头字段名或任何可识别的请求侧特征。无法确定触发该漏洞的具体请求模式，不能构造有效规则。 |
| CVE-2026-160203 | SKIP | HIGH | CVE-2026-160203 is a path traversal vulnerability in Project Zomboid's Lua mod sandbox (ServerSettings.saveSpawnPointsFile). The attack vector is a malicious Lua mod file executed locally on the game  |
| CVE-2026-160204 | SKIP | HIGH | The vulnerability is a local privilege escalation through an unauthenticated Windows named pipe (MuseHubUpdaterService), not an HTTP request path or web-facing endpoint, so no NginxGuard HTTP WAF rule |
| CVE-2026-160206 | SKIP | HIGH | This is an authorization/privilege-escalation vulnerability (CWE-863). The attack relies on an authenticated user with 'users.write' permission sending a legitimate-looking API request to the manualUp |
| CVE-2026-160207 | REJECT | MEDIUM | The CVE describes path traversal through the http_json_proxy() path value, where authenticated users send percent-encoded ../ segments. The request-side fingerprint is the http_json_path JSON field co / AND 至少需要 2 个子条件 |
| CVE-2026-160211 | SKIP | HIGH | The described attack is a normal Engine.IO WebSocket upgrade request combined with a client-side connection reset during asynchronous verification; the provided material does not identify a request-si |
| CVE-2026-160212 | SKIP | HIGH | The vulnerability is in the MySqlConnector client library's deferred TLS certificate validation during MySQL authentication, not an HTTP request-handling endpoint. No HTTP request-side path, payload,  |
| CVE-2026-160214 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-160219 | SKIP | MEDIUM | The provided materials describe the vulnerable DataSourceEditDwr methods but do not include a concrete HTTP request path, DWR call encoding, or request payload fields needed to build a reliable reques |
| CVE-2026-160220 | RULE | MEDIUM | Dash /_dash-update-component 过滤器代码注入 (MEDIUM): 锚定端点 + body 含 __import__/exec(/eval(/os.system 等代码执行特征 |
| CVE-2026-160221 | SKIP | HIGH | CVE-2026-160221 concerns code injection through malicious MDF3/MDF4 files processed by mdfreader, not an HTTP request endpoint or request-side payload. The provided material contains no web request fe |
| CVE-2026-160224 | SKIP | HIGH | The vulnerability is in AeroSandbox's local Python load() deserialization of .asb files; the provided materials do not identify any HTTP endpoint, request parameter, or web-facing upload path that Ngi |
| CVE-2026-160225 | SKIP | HIGH | The vulnerability is in NDlib's local NDQL experiment parsing and _safe_eval() sandbox escape, not a documented HTTP endpoint or request-side protocol. The provided materials do not establish a concre |
| CVE-2026-160226 | SKIP | HIGH | The vulnerability is triggered by a crafted NetCDF result file's camera_shape attribute when reopened locally; the provided materials do not identify an HTTP endpoint or request-side fingerprint that  |
| CVE-2026-160230 | SKIP | MEDIUM | The provided materials describe the vulnerability conceptually and reference source files, but they do not include a concrete HTTP request format, import endpoint, method, body schema, or exploit payl |
| CVE-2026-160231 | REJECT | MEDIUM | The CVE exposes sensitive GraphQL fields userIntegrations, userNotificationPlatforms, and userAccessLinks. A request-side fingerprint is the presence of one of these field names in the raw request bod / AND 至少需要 2 个子条件 |
| CVE-2026-160237 | SKIP | HIGH | PwnDrop WebDAV 未认证 PUT 截断: 规则仅凭 Translate/WebDAV UA 头全局拦 PUT, 会误伤合法 WebDAV 客户端 (Windows WebDAV 亦发 Translate: f), 且无 PwnDrop 专属端点可锚定 |
| CVE-2026-160238 | SKIP | HIGH | fused-render 终端 DNS 重绑定: 合法前端同样携带 X-Fused 头调用 POST /api/terminal, 按该头拦截会误伤正常终端功能; 修复点在 Host 校验而非请求指纹 |
| CVE-2026-160239 | RULE | MEDIUM | rustguac 受限 API token 签发全权限 token (MEDIUM): 人工收紧为 POST /api/me/tokens + JSON + Authorization Bearer (token 调用) 且 body 缺 max_role/expires_at, 避开浏览器登录态正常签发 |
| CVE-2026-160240 | SKIP | HIGH | rustguac 用户管理员越权签发 token: POST /api/admin/user-tokens 为合法管理员功能, 攻击与正常请求仅角色权限不同, WAF 请求侧无法区分 |
| CVE-2026-160307 | SKIP | MEDIUM | The vulnerability is a missing authorization flaw on the WebSocket endpoint /ws/containerShell. The PoC is a PDF that cannot be parsed for specific request-side signatures. Since the issue is purely a |
| CVE-2026-160308 | REJECT | MEDIUM | The disclosed issue is missing authorization on the Easypanel tRPC procedure projects.getDockerContainers. A request-side fingerprint is the procedure name in the decoded request path, so block reques / AND 至少需要 2 个子条件 |
| CVE-2026-160309 | RULE | MEDIUM | The CVE identifies the WebSocket endpoint /ws/serviceLogs and the injectable argument composeInternalService. The rule anchors on that endpoint and detects shell metacharacters in the composeInternalS |
| CVE-2026-160310 | RULE | MEDIUM | Anchors the known vulnerable endpoint /api/upload-code and blocks requests where the serviceName argument contains a path-traversal sequence, covering both query-string and request-body forms and comm |
| CVE-2026-160330 | SKIP | HIGH | The provided materials describe the vulnerability and the fix, but do not include a concrete HTTP request path, method, or request body schema needed to anchor a WAF rule without guessing. |
| CVE-2026-160332 | SKIP | HIGH | Dozzle 未认证 DNS 重绑定: /api/events/stream 与 /api/hosts/{host}/containers/{id}/exec 是正常日志流/终端接口, 无条件拦截会破坏合法功能; 应按 Host/认证态判断 |
| CVE-2026-160333 | RULE | MEDIUM | Dozzle 通知接口 no-cors CSRF (MEDIUM): POST /api/notifications/ 且 Content-Type 为 text/plain, 合法前端使用 application/json |
| CVE-2026-160415 | SKIP | HIGH | The provided materials describe the vulnerability and affected methods, but do not include a concrete HTTP request path, Socket.IO transport framing, or exact payload encoding needed to build a reliab |

> 草稿仅写入 report/llm/2026-12-27/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
