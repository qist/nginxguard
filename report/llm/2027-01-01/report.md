# LLM 旁路转换报告 2027-01-01

模型: `kilo-auto/free` | 本轮处理 8 条 | 当日累计 8 条 | 当日草稿 3 条 | 队列剩余 93 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2026-160777 | RULE | HIGH | The CVE description explicitly states that setting _isimport and _importtype to 'slack' on the /api/Tickets endpoint triggers the authentication bypass. These are highly specific query-string paramete |
| CVE-2026-162635 | SKIP | HIGH | The vulnerability is a stack-based buffer overflow in the ADCS Power Control Telecommand Handler of upsat-ecss-services, a satellite embedded system. The PoC reference page content is truncated and do |
| CVE-2026-162739 | SKIP | MEDIUM | The CVE describes OS command injection via the ParameterArray argument in Lan1_SetIpv4StaticIp/Lan2_SetIpv4StaticIp functions of ICP DAS UA-2200. However, the provided materials do not reveal the actu |
| CVE-2026-162740 | SKIP | MEDIUM | The CVE description identifies the vulnerable endpoint (/app/Web/Server/ArmAngstromInstructionSet.js via _GetWebAllLink_ function) and the vulnerable parameter (ParameterArray), but the provided PoC e |
| CVE-2026-162750 | RULE | MEDIUM | The CVE identifies command injection through the iface argument of tcpdump.cgi. The rule anchors to that endpoint and blocks iface values containing shell metacharacters or their common URL-encoded fo |
| CVE-2026-162950 | RULE | MEDIUM | The vulnerability is a buffer overflow in Tenda AC15 /goform/WifiExtraSet triggered by an oversized wpapsk_crypto value. The rule anchors the specific endpoint and detects an abnormally long wpapsk_cr |
| CVE-2026-162960 | REJECT | LOW | decision 非法: '' |
| CVE-2026-163802 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): https://text.pollinations.ai/openai: HTTP Error 402: Payment Required / https://api.free.ai/v1: HTTP Error 429: Too Many Requests / https://ai-gateway.kilo.ai/api/v1: LLM 响应内容为空: {"id":"01a2d37a-45ae- |

> 草稿仅写入 report/llm/2027-01-01/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
