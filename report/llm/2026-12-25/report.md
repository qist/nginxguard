# LLM 旁路转换报告 2026-12-25

模型: `openai-fast` | 本轮处理 8 条 | 当日累计 81 条 | 当日草稿 2 条 | 队列剩余 34 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2020-37295 | SKIP | HIGH | node-git-lib 库函数 add() 命令注入, 无 HTTP 端点/请求侧特征 |
| CVE-2026-125539 | SKIP | HIGH | Windows Cloud Files 驱动本地提权, 非 HTTP 请求侧 |
| CVE-2026-128008 | SKIP | HIGH | Windows IIS 协议层越界读 (网络栈), 攻击帧不进入 HTTP 请求检测 |
| CVE-2026-128142 | SKIP | HIGH | Windows IIS 协议层堆溢出 (网络栈), 攻击帧不进入 HTTP 请求检测 |
| CVE-2026-131683 | SKIP | HIGH | Windows Print Spooler UAF 本地提权, 非 HTTP 请求侧 |
| CVE-2026-133062 | SKIP | HIGH | Moodle 外部数据库选课插件 SQLi, 依赖应用端点与认证态, 无通用高特异指纹 |
| CVE-2026-134105 | SKIP | HIGH | SQL Server 本地反序列化提权, 非 HTTP 请求侧 |
| CVE-2026-134107 | SKIP | HIGH | SQL Server 网络协议 UAF, 非 HTTP 请求侧 |
| CVE-2026-142657 | SKIP | HIGH | PowerShell 本地安全特性绕过, 非 HTTP 请求侧 |
| CVE-2026-142670 | SKIP | HIGH | Windows SMB 客户端 UAF DoS, 非 HTTP 请求侧 |
| CVE-2026-142680 | SKIP | HIGH | Windows 私有字符编辑器本地堆溢出, 非 HTTP 请求侧 |
| CVE-2026-142716 | SKIP | HIGH | Windows HTTP Protocol Stack (http.sys) 协议层 DoS, 攻击帧不进入 WAF |
| CVE-2026-142731 | SKIP | HIGH | Windows DirectX 本地 UAF, 非 HTTP 请求侧 |
| CVE-2026-142745 | SKIP | HIGH | Windows SMB 客户端类型混淆 DoS, 非 HTTP 请求侧 |
| CVE-2026-142759 | SKIP | HIGH | SQL Server TDS 网络协议 SQLi 提权, 非 HTTP 请求侧 |
| CVE-2026-144357 | SKIP | HIGH | SQL Server 网络协议堆溢出, 非 HTTP 请求侧 |
| CVE-2026-157897 | RULE | HIGH | SeaDoc sdoc-server <=3.0.11 applyOperations() 原型污染 (CRITICAL 9.9): 仅拦同时含 __proto__ 路径与 slate set_node/insert_node 操作 |
| CVE-2026-157950 | SKIP | HIGH | Quarkus MCP 通知流 ID 可预测/所有权校验缺陷, 无请求侧高特异指纹 |
| CVE-2026-159132 | SKIP | HIGH | GoClaw 用户身份伪造 (认证态缺陷), user_id/X-GoClaw-User-Id 正常与攻击请求不可区分 |
| CVE-2026-159133 | SKIP | HIGH | GoClaw 多租户角色映射提权 (认证态缺陷), 无请求侧区分特征 |
| CVE-2026-159138 | SKIP | HIGH | eloquent-power-joins orderByPowerJoins SQLi, 依赖宿主应用排序参数, 已有通用 SQLi 规则覆盖 |
| CVE-2026-159139 | SKIP | HIGH | Dagu 命令替换注入, 依赖 DAG 参数与 operator 权限, 已有通用命令注入规则覆盖 |
| CVE-2026-159141 | SKIP | HIGH | FileGator 缓存键大小写认证绕过, 请求侧与正常用户名不可区分 |
| CVE-2026-159152 | RULE | HIGH | facileManager <=6.0.11 客户端安装分支未授权读 SSH 私钥 (CVSS 10.0, PoC 实证): 正常客户端只请求 ssh=user/key_pub, 锚定 key_priv + 固定 AUTHKEY default |
| CVE-2026-159153 | RULE | HIGH | Platypush <=1.4.1 /resources/<path> 未授权路径穿越 (CVSS 9.8, PoC 实证 ..%2f): uri 一次解码后 + 编码残留双层覆盖 |
| CVE-2026-159154 | SKIP | HIGH | Webmin save_user.cgi UID 范围越权, UID=0 在合法根账号编辑中亦存在, 误伤面不可接受 |
| CVE-2026-159157 | SKIP | HIGH | SonicJS 密码重置 Origin 投毒, 合法与伪造 Origin 无通用区分规则 |
| CVE-2026-159159 | SKIP | HIGH | libopenapi-validator 百分号编码路径校验绕过, 属路由归一化差异, 泛化拦截会误伤正常编码路径 |
| CVE-2026-159160 | SKIP | HIGH | libopenapi-validator base path 前缀剥离绕过 (/apistatus), 与正常 API 路径不可区分 |
| CVE-2026-159162 | SKIP | HIGH | openDCIM PanelPole2 属性 SQLi, 需认证写权限, 已有通用 SQLi 规则覆盖 |
| CVE-2026-159168 | SKIP | HIGH | Directus apply-query 关系权限过滤丢失, 认证态/授权逻辑缺陷, 无请求侧指纹 |
| CVE-2026-159169 | RULE | HIGH | Directus <12.8.0 convertWildcards() 通配符别名内存耗尽 DoS (CVSS 7.5): 同时出现 fields=* 与 alias[*] |
| CVE-2026-159172 | SKIP | HIGH | Workout-tracker auto_import_directory 路径设置越权, 合法配置与攻击路径均可为绝对路径, 无法区分 |
| CVE-2026-159174 | RULE | HIGH | local-content-share <=37 五个文件处理端点路径穿越 (CVSS 9.8): 仅拦端点前缀 + 目录段穿越 |
| CVE-2026-159177 | RULE | HIGH | GoDoxy <0.36.0 分号路径参数/反斜杠鉴权绕过 (CVSS 7.5): 请求路径中出现 ..; / ..\ / 编码残留形态 |
| CVE-2026-159184 | SKIP | HIGH | Filestash /onlyoffice/event SSRF, 合法回调本身携带内部 url 字段, 无法可靠区分恶意目标 |
| CVE-2026-159269 | SKIP | HIGH | mcp-for-stata dofile_path 命令注入, 未给出 HTTP 端点/PoC, 已有通用命令注入规则覆盖 |
| CVE-2026-159270 | SKIP | HIGH | alldata glueType/glueSource 命令注入, 未给出 HTTP 端点/PoC, 已有通用命令注入规则覆盖 |
| CVE-2026-159271 | SKIP | HIGH | edu_mall orderField SQLi, 未给出 HTTP 端点/PoC, 已有通用 SQLi 规则覆盖 |
| CVE-2026-159272 | SKIP | HIGH | GalleryCMS 硬编码会话密钥, 服务端密钥管理缺陷, 无请求侧特征 |
| CVE-2026-159274 | SKIP | HIGH | alldata querySql/tableName SQLi, 未给出 HTTP 端点/PoC, 已有通用 SQLi 规则覆盖 |
| CVE-2026-159283 | SKIP | HIGH | WrenAI saveDataSource 缺失认证, 授权/认证态缺陷, 无请求侧区分指纹 |
| CVE-2026-159295 | RULE | HIGH | D-Link DIR-1260 <=4.5.2 /cpe JSON-RPC 鉴权绕过 (CVSS 9.3, 公开 PoC): 锚定 /cpe + 无 Password 的 root Login 或无 DMSD-Access-Token 的 GetConfig/GetParameterValues |
| CVE-2026-159296 | SKIP | HIGH | Linksys MR7350 lighttpd max-connections=42 半开连接耗尽 DoS (CVSS 7.5): 攻击为 60 条挂起 TCP 连接 + 大 Content-Length 不发包体, 属传输/连接层速率限制范畴, 单请求与正常 POST /JNAP/ 不可区分 |
| CVE-2026-159331 | SKIP | HIGH | Securo <=0.19.0 硬编码 JWT SECRET_KEY (CVSS 7.3): 伪造 JWT 与合法 JWT 在请求侧形态一致, WAF 无法校验签名, 属服务端密钥管理缺陷 |
| CVE-2026-159334 | SKIP | HIGH | HarnessRouter <=0.44.4 硬编码默认凭据 super_admin/harnessrouter (CVSS 8.3): 默认凭据登录与正常管理员登录请求不可区分, 需账号/口令策略处置 |
| CVE-2026-159336 | RULE | HIGH | itsourcecode Stock Management System 1.0 php_action/core.php 鉴权跳转不终止 (公开 PoC): 锚定 /php_action/*.php 且无 PHPSESSID 会话 cookie |
| CVE-2026-159417 | SKIP | HIGH | Convex Auth 邮箱/手机参数混用账号接管, 认证流程逻辑缺陷, 无请求侧高特异指纹 |
| CVE-2026-159418 | SKIP | HIGH | Tianji 自定义监控脚本 SSRF, 需 workspace 写权限且脚本内容任意, 已有通用 SSRF/CMDi 规则覆盖 |
| CVE-2026-159420 | SKIP | HIGH | Convex Auth 验证码限流绕过 (邮箱变体), 限流逻辑缺陷, 需速率层而非规则层防护 |
| CVE-2026-159421 | SKIP | HIGH | Convex Auth 仅 code 参数爆破绕过限流, 限流逻辑缺陷, 需速率层防护 |
| CVE-2026-159426 | SKIP | HIGH | Certimate SSH 主机密钥校验缺失 (MITM), 属出站连接校验缺陷, 入站 WAF 不可见 |
| CVE-2026-159427 | SKIP | HIGH | rpc-websockets 非可迭代 params 未捕获异常 DoS, WebSocket 帧内容不在 HTTP 检测范围 |
| CVE-2026-159430 | SKIP | HIGH | phpRedisAdmin 导出 CRLF 注入, 需先污染 Redis 并在管理端重放, 无直接请求侧指纹 |
| CVE-2026-159432 | SKIP | HIGH | Zr.Admin.NET 越权修改部门外用户, 认证态/数据域缺陷, 无请求侧区分特征 |
| CVE-2026-159435 | SKIP | HIGH | rConfig SSO 未审批账号重置密码提权, 认证状态缺陷, 请求侧不可区分 |
| CVE-2026-159436 | SKIP | HIGH | rConfig Apache 配置 symlink 权限缺陷, 本地提权链, 需已有代码执行权限 |
| CVE-2026-159443 | RULE | HIGH | facileManager <=6.0.11 addserial POST 参数名 SQL 注入 (CVSS 10.0, PoC 实证): 锚定注入参数名 server_status='active' + addserial + 固定 AUTHKEY default |
| CVE-2026-159444 | SKIP | HIGH | Platypush 音乐元数据存储型 XSS, 攻击经 MPD/流元数据注入, 无可靠请求侧特征 |
| CVE-2026-159510 | SKIP | HIGH | treg POST /run 参数注入, 依赖 allow-list CLI 与目录策略, 无通用高特异指纹 |
| CVE-2026-159537 | SKIP | HIGH | Argo CD Chart.yaml home javascript: 存储型 XSS, 需Chart仓库控权与用户点击, 无请求侧攻击指纹 |
| CVE-2026-159562 | SKIP | HIGH | Argo CD 已提交符号链接指向 .git 触发 RCE, 攻击载荷位于 Git 仓库内容, HTTP 请求与正常 manifest 请求不可区分 |
| CVE-2026-159564 | RULE | HIGH | Argo CD <3.4.19 Kustomize helmCharts.releaseName 参数注入 RCE (CVSS 9.9, 官方 PoC): 锚定 --post-renderer= 参数注入 + helmCharts/releaseName 上下文 |
| CVE-2026-159566 | SKIP | HIGH | Argo CD 预认证空 gRPC-Web 消息 nil pointer DoS, 无可用载荷指纹 (空消息) |
| CVE-2026-159568 | SKIP | HIGH | Argo CD /api/badge 存储型 XSS, 恶意标记位于 Application 状态字段而非 badge 请求本身 |
| CVE-2026-159570 | SKIP | HIGH | Argo CD repository upsert 权限校验缺失, 认证态/授权逻辑缺陷, 无请求侧区分特征 |
| CVE-2026-159571 | RULE | HIGH | Argo CD 伪造 Argocd-User-Groups / Argocd-Target-Cluster-URL 头提权 (CVSS 8.2): 该头仅用于内部转发, 外部客户端携带即视为伪造 |
| CVE-2026-159572 | SKIP | HIGH | Argo CD GetManifestsWithFiles tar 解包符号链接穿越, 载荷为压缩归档二进制, 正则无法可靠识别 |
| CVE-2026-159576 | SKIP | HIGH | Argo CD ApplicationSet 删除命名空间校验缺失, 认证态/授权逻辑缺陷, 无请求侧特征 |
| CVE-2026-159577 | SKIP | HIGH | Argo CD /api/webhook 空路径仓库 URL 数组越界 panic, 需解析 webhook JSON 结构判空, 不宜用正则表达 |
| CVE-2026-159579 | SKIP | HIGH | Argo CD ApplicationSet 集群凭证经由 annotation 泄漏, 授权/信息泄露逻辑缺陷, 无请求侧指纹 |
| CVE-2026-159580 | SKIP | HIGH | Argo CD Bitbucket/AzureDevOps PR generator allowlist 绕过, 配置态授权缺陷, 无通用请求侧特征 |
| CVE-2026-159594 | SKIP | HIGH | BlueZ ATT encode_pdu() 整数溢出, 蓝牙协议层漏洞, 非 HTTP 请求侧 |
| CVE-2026-159629 | SKIP | HIGH | CFDP (CCSDS Compact Data Transfer Protocol) is a space communications protocol operating over proprietary binary links, not HTTP. The vulnerability is in FilesystemBasedFilestore.constructTarget() whi |
| CVE-2026-159635 | SKIP | MEDIUM | The vulnerability is a two-stage attack: (1) an authenticated user pushes a git tag containing shell metacharacters, then (2) requests the tagList API to trigger command execution. The PoC/reference m |
| CVE-2026-159640 | SKIP | MEDIUM | The vulnerability is a stored OS command injection via the patch filePath field in Dokploy's patch.create/patch.saveFileAsPatch API. The payload is persisted in the database and later executed during  |
| CVE-2026-159697 | REJECT | - | LLM 输出不是合法 JSON |
| CVE-2026-159702 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://text.pollinations.ai/openai: HTTP Error 402: Payment Required / https:// |
| CVE-2026-160023 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-160023 描述的是 Magnitude CLI ACN 本地方案中 CORS 起源验证缺失的漏洞，涉及 null 和 file:// 起源接受以及 /health /rpc 端点。但提供的材料仅为 GitHub 仓库导航链接和提交信息，未给出具体的 HTTP 请求结构、攻击 payload 格式或正常流量特征。无法提取出可用于构建 NginxGuar |
| CVE-2026-160024 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://text.pollinations.ai/openai: HTTP Error 402: Payment Required / https:// |
| CVE-2026-160025 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-160025 描述的是配置文件中硬编码凭证的存储漏洞，攻击者通过代码执行获取密钥后访问特定 API 端点。提供的参考链接指向 config.ini、main.py 和平台同步脚本的源码路径，但未提供实际的漏洞利用请求示例、具体的 API 路径模式或请求特征。无法从中推导出可供 WAF 规则锚定的具体端点或 payload 指纹。 |

> 草稿仅写入 report/llm/2026-12-25/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
