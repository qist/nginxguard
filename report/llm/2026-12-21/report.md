# LLM 旁路转换报告 2026-12-21

模型: `openai/gpt-4o-mini` | 本轮处理 8 条 | 当日累计 22 条 | 当日草稿 0 条 | 队列剩余 100 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2026-102575 | SKIP | HIGH | 材料仅说明 IBM Sterling B2B Integrator 与 Sterling File Gateway 存在需高权限认证的 SQL 注入，未给出任何受影响端点、参数名、请求字段或 payload 片段；且报告中明确称缺乏公开 PoC。无法在不猜测的情况下锚定具体端点或高特异 payload 指纹，故输出 SKIP。 |
| CVE-2026-105462 | SKIP | HIGH | 材料仅说明 IBM Sterling B2B Integrator / File Gateway 的 dashboard 存在持久型 XSS，未提供受影响的具体端点、请求参数或 payload 片段，且明确缺乏公开 PoC，因此无法在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2026-107374 | SKIP | HIGH | 材料仅披露漏洞位于 SOAP 的 uploadFrom/downloadTo 操作，未给出实际 HTTP URI、SOAPAction、XML 元素/参数名或可复现的路径穿越 payload。无法在不猜测端点路径和报文结构的情况下构造满足“锚定具体端点或高特异 payload 指纹”的规则。 |
| CVE-2026-108369 | SKIP | HIGH | 材料只说明 IBM TRIRIGA 5.0.0–5.0.10 存在“未认证 ObjectBroker 记录导出与可逆密码掩码”这一敏感信息泄露问题，未给出任何请求侧特征：没有暴露端点的路径、查询参数、请求体结构或 payload 指纹，也没有 PoC 请求片段。按规则要求，无法将规则锚定到具体端点或高特异 payload；如果仅按 method、content_type 或泛化路径拦截，就会违反禁 |
| CVE-2026-108370 | SKIP | HIGH | 材料仅确认 IBM TRIRIGA 存在未认证 Java 反序列化（CWE-502），未提供受影响端点、参数或请求体字段、序列化格式及 payload 指纹；报告还明确无公开 PoC。无法在不猜测的前提下构造锚定端点或高特异 payload 的请求侧规则。 |
| CVE-2026-118130 | SKIP | HIGH | 材料未提供可锚定的上传端点路径、表单字段名、multipart 参数名或高特异 payload 指纹。漏洞依赖管理员配置的空扩展名段、可绕过验证的文件上传字段及服务器未启用 .htaccess PHP 执行阻断等多个非默认条件，且 PoC 片段仅为 CVE JSON 与 Nuclei 模板元数据，缺少实际 HTTP 请求特征。仅凭 method/content_type 或泛化路径拦截违反规则要求 |
| CVE-2026-125928 | SKIP | HIGH | 材料仅说明 Red Hat Quay 旧版 v1 API 存在授权绕过：请求体中的镜像标识符所解析出的 manifest 未校验是否属于请求所指定的仓库。材料未提供具体 v1 端点路径、请求体字段名或结构、参数格式或可用的高特异 payload 指纹，因此无法在仅依据给定材料的前提下编写锚定端点或 payload 的规则，也不能用仅按 method/content_type 或泛化路径的规则替代。 |
| CVE-2026-125929 | SKIP | HIGH | 材料没有给出可确定请求侧特征的信息：描述中，漏洞是否触发取决于管理员将组织上游代理配置为恶意服务器，代理缓存只会把用户会话 Cookie 转发给该上游，并把上游响应回显到 registry origin；人物打开“crafted link”只是结果，材料没有给出该链接的具体 URI、参数、请求头或请求体特征。PoC/证据片段仅为 CVE 元数据和公告摘要，没有可用请求样本。现有请求条件对象也未提供 |
| CVE-2026-125930 | SKIP | HIGH | 材料仅说明 Red Hat Quay 旧版 v1 API 存在授权范围绕过：任意 scope 凭据可获取携带账户完整权限的签名 grant，并可用于读取私有仓库元数据或设置账户密码。材料未给出具体端点路径、请求参数、请求头或 payload 指纹，无法在不猜测的情况下编写锚定具体端点或高特异 payload 的 WAF 规则。 |
| CVE-2026-125931 | SKIP | HIGH | 材料仅说明 Red Hat Quay OAuth 应用授权端点未校验请求的 scope 与所持凭据的 scope 是否一致，从而允许低权限 token 获取更高权限 token；未给出该端点的具体路径、参数名、请求格式，也未给出可利用的高权限 scope 值或 PoC 请求。合法授权请求与攻击请求在请求侧几乎完全一致（同样访问授权端点、同样携带 scope 参数，差异只在服务端对凭据权限的校验）， |
| CVE-2026-125962 | SKIP | HIGH | 材料仅说明 Red Hat Quay OAuth 同意页存在存储型 XSS：应用名称被当作 AngularJS 表达式执行；但未给出具体端点、参数名或可锚定的 payload 指纹，且注入发生在已存储的应用名称中。因此，仅凭现有材料无法构造一条具备高特异性的请求侧 WAF 规则，必须输出 SKIP。 |
| CVE-2026-127465 | SKIP | HIGH | 材料只有 Oracle 对 OpenGrok 1.15.0 的通用严重性描述（未授权网络访问、可导致接管），以及若干仅重复同一描述的漏洞库元数据记录。没有任何端点、参数、请求体、PoC payload 或触发条件的技术细节，无法在不猜测的前提下确定高特异性的请求侧指纹。 |
| CVE-2026-127503 | SKIP | HIGH | 材料仅说明 OpenGrok 1.3.9 - 1.14.19 存在未认证远程信息泄露，未给出受影响的具体端点、请求参数、payload 特征或 PoC 请求。现有片段只有 CVE 元数据和 Oracle 公告索引，且该索引未包含本 CVE 的修复细节，因此不足以构造锚定端点或高特异 payload 指纹且不误拦正常请求的 WAF 规则。 |
| CVE-2026-127586 | SKIP | HIGH | 材料仅有 CVE 描述和 Oracle MOS 映射页，未提供任何 PoC、受影响端点的 HTTP 请求特征或高特异 payload 指纹。Oracle OCI CLI 是本地 CLI 工具，描述只给出 CVSS 向量和“需要用户交互”，无法据此确定请求侧可锚定的 uri/args/body/header 特征；按规则不得仅凭 method/content_type 或泛化路径进行拦截，因此跳过。 |
| CVE-2026-155989 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-155991 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156191 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156196 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156211 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156212 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156226 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156245 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |

> 草稿仅写入 report/llm/2026-12-21/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
