# LLM 旁路转换报告 2026-12-30

模型: `kilo-auto/free` | 本轮处理 8 条 | 当日累计 8 条 | 当日草稿 0 条 | 队列剩余 93 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2026-107101 | SKIP | HIGH | The CVE description only states 'authentication bypass via host header injection' without specifying the targeted endpoint, the spoofed Host header value, or any other request-side fingerprint. The re |
| CVE-2026-107105 | SKIP | HIGH | The available materials (NVD description and CISA KEV listing) do not provide any specific request-side indicators such as endpoint paths, payload patterns, headers, or query parameters. The descripti |
| CVE-2026-13403 | SKIP | MEDIUM | The CVE description mentions a 'PDF generation endpoint' and an 'arbitrary code query parameter' but does not provide the actual URI path of the endpoint nor the exact parameter name. The reference li |
| CVE-2026-149566 | SKIP | LOW | 材料不足以确定请求侧特征。CVE-2026-149566 描述仅提及 'sendmail workflow' 和 'authenticated attacker with administrative privileges'，未提供具体的请求路径、参数名称、Body 结构或 URL 模式。缺少这些特征，无法构建锚定端点或高特异 payload 指纹的 WAF 规则。 |
| CVE-2026-160616 | SKIP | LOW | The provided material only describes an access-control weakness in an unspecified external API and does not include a concrete endpoint, method, parameter, payload, or other request-side fingerprint n |
| CVE-2026-160618 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://ai-gateway.kilo.ai/api/v1: HTTP Error 404: Not Found / https://text.pollinations.ai/openai: HTTP Error 402: Payment Required / https://api.free.ai/v1: HTTP Error 402: Payment Required / https: |
| CVE-2026-160619 | SKIP | HIGH | The CVE description states the vulnerability involves deserialization of untrusted data via a 'device integration' that requires the attacker to 'write a crafted file into a sensitive location.' This  |
| CVE-2026-94182 | SKIP | MEDIUM | The CVE description and PoC references indicate a weak authentication / unauthenticated token leak in PaperCut's XML-RPC system (specifically the Release Station component), but no concrete request-si |

> 草稿仅写入 report/llm/2026-12-30/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
