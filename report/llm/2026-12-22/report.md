# LLM 旁路转换报告 2026-12-22

模型: `openai/gpt-4o-mini` | 本轮处理 8 条 | 当日累计 108 条 | 当日草稿 5 条 | 队列剩余 82 条

| CVE | 结果 | 置信度 | 说明 |
|---|---|---|---|
| CVE-2021-3742 | SKIP | HIGH | 材料只说明攻击者上传含 SSRF payload 的 SVG 作为头像、并在新标签页打开时触发，未给出具体上传端点、请求参数名、SVG 内恶意 URL/标签的具体形态或可利用的 PoC 请求。仅凭 content_type 为 image/svg+xml 或泛化的 avatar/SVG 路径会误伤正常 SVG 上传，且端点未知，无法构造满足“锚定具体端点或高特异 payload 指纹”的规则。 |
| CVE-2021-3838 | RULE | MEDIUM | 材料明确说明攻击者会把 phar:// 协议传给 file_get_contents() 以触发 PHAR 反序列化，但未给出具体端点或参数名。因此只能以高特异 payload 指纹 phar://（含 URL 单次或双重编码形态）作为依据，匹配查询串与原始请求体；由于缺少实际 HTTP PoC 和端点信息，置信度为 MEDIUM。 |
| CVE-2021-3902 | SKIP | HIGH | 材料仅描述 dompdf/dompdf 的 SVG 解析器存在 XXE/SSRF/PHAR 反序列化风险，未提供任何实际 SVG 请求体、参数名、上传端点或 payload 片段。PoC 部分只有补丁提交与模板链接，没有可提取的请求侧指纹；dompdf 是库，其输入形态（文件上传、内联 SVG、base64 图片等）和暴露端点均无法由材料确定。按约束不得猜测端点或编写泛化规则，故 SKIP。 |
| CVE-2022-0080 | SKIP | HIGH | CVE-2022-0080 是 mruby 运行时中的堆缓冲区溢出（proc.c 中 irep 引用计数处理缺陷），属于嵌入语言运行时/库层面的漏洞。给定材料只有 NVD 描述、相关链接和 commit 摘要，未提供 HTTP 端点、请求参数、HTTP 请求头或请求体中会触发该漏洞的特征载荷。因此无法仅凭请求侧特征制定可准确适用的 WAF 规则，按要求不进行猜测。 |
| CVE-2022-1884 | RULE | HIGH | 材料明确指出文件上传时 tree_path=.git. 是写入 .git 目录的高特异载荷指纹。规则在查询串或请求体中检测 tree_path 的字面形式及 %2E 编码形式，不依赖材料未给出的具体端点和请求方法。 |
| CVE-2022-45048 | SKIP | HIGH | 材料只说明：已认证且具备适当权限的用户可以创建包含表达式的策略，并利用该策略触发代码执行漏洞；但材料没有提供可利用的端点、请求参数、表达式 payload 或任何请求侧特征，因此无法在不猜测的前提下构造高特异性的 WAF 规则。 |
| CVE-2022-45357 | SKIP | HIGH | CVE-2022-45357 是 WordPress 插件 1003 Mortgage Application（<=1.75）中的 CSV 注入漏洞（CWE-1236）：恶意内容作为普通表单字段提交后，被保存在后台，直到管理员导出 CSV 并用电子表格软件打开时才会触发。这是客户端、存储型风险，触发发生在本地电子表格而非 HTTP 请求中。给定材料只有描述和 Patchstack 概述，没有任何  |
| CVE-2022-45360 | SKIP | HIGH | 材料仅说明 Commenter Emails <= 2.6.1 存在 CSV Injection（CWE-1236），未提供可利用端点、受影响参数、注入字段或请求侧 payload 指纹；且无 PoC。无法在不猜测的前提下构造锚定具体端点或高特异 payload 的 WAF 规则。 |
| CVE-2022-45370 | SKIP | HIGH | 材料只说明 WordPress Comments Import & Export <= 2.3.1 存在 CSV 公式注入（CWE-1236），未提供可利用的请求端点、参数名或具体公式 payload。该漏洞通常发生在导出 CSV 后由电子表格打开时触发，请求侧没有可锚定的高特异特征；仅按插件路径、method 或 content_type 拦截会误伤，因此不足以生成可靠规则。 |
| CVE-2022-45810 | SKIP | HIGH | 材料只说明 Icegram Express 至 5.5.2 存在 CSV 公式注入（CWE-1236），但没有给出受影响的端点、请求参数、注入字段或可用的 PoC。因此无法确定请求侧的 URI、args、body 等特征，规则不能凭猜测生成。 |
| CVE-2022-46802 | SKIP | HIGH | 材料只说明该 WordPress 插件存在 CSV 公式注入漏洞（CWE-1236），未提供可确定请求侧特征的端点、参数或 PoC 载荷。该漏洞是导出的 CSV 文件中的公式元素未正确中和，无法仅依据现有材料构造锚定具体端点或高特异 payload 的 WAF 规则。 |
| CVE-2022-46808 | SKIP | HIGH | 现有材料只说明 ARMember 3.4.11 及更早版本存在 SQL 注入，但没有给出易受攻击的端点、参数名、请求方法或 payload 指纹；因此无法在不猜测的前提下构造满足“锚定具体端点或高特异 payload 指纹”要求的规则。 |
| CVE-2022-46818 | SKIP | HIGH | 所提供的材料仅包含 CVE 描述和通用参考链接，未给出受影响的插件端点（如 admin-ajax action、REST 路由或具体 PHP 文件）、易受攻击的参数名，也没有任何 PoC 请求或 payload 片段。trickest 页面明确写明“No PoCs from references.”，其余来源只有描述和 CVSS 信息。因此无法在不猜测的情况下锚定请求侧特征（uri/args/bo |
| CVE-2022-46859 | SKIP | HIGH | 现有材料仅说明 Spiffy Calendar <= 4.9.1 存在认证后的 SQL 注入，未提供具体端点、易受攻击参数、PoC 请求或 payload 指纹，因此无法在不猜测的情况下构造锚定端点或高特异 payload 的 WAF 规则。 |
| CVE-2022-47420 | SKIP | HIGH | 材料只说明 Accessibility Suite by Online ADA <= 4.12 存在 SQL 注入，未给出受影响的端点、参数名或请求侧 payload 特征；PoC 明确为“No PoCs from references.”，无法构造满足端点/高特异指纹要求且不误报的规则。 |
| CVE-2022-47426 | SKIP | HIGH | 材料仅说明 WordPress Neshan Maps 插件 <= 1.1.4 存在 SQL 注入，未提供可利用的插件端点、参数名、请求方法或 PoC payload，且明确标注无 PoC。无法在不猜测的前提下给出锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2022-47428 | SKIP | HIGH | 材料仅说明 WordPress 插件 Booking calendar, Appointment Booking System <= 3.2.7 存在 SQL 注入，未提供可利用的端点、参数名、请求方法或 PoC payload，无法在不猜测的情况下编写满足端点或高特异 payload 指纹要求的请求侧规则。 |
| CVE-2022-47445 | SKIP | HIGH | 材料仅说明 WordPress 插件 Be POPIA Compliant <= 1.2.0 存在 SQL 注入，未提供任何 PoC、请求参数名、受影响端点、payload 形态或利用方式，无法确定具体的请求侧特征，因此不能在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2022-47588 | SKIP | HIGH | 材料仅说明 WordPress Simple Photo Gallery 插件（<= v1.8.1）存在 SQL 注入，未给出任何 PoC 请求、受影响端点、参数名或高特异 payload 指纹；参考链接内容也被截断，无法确定请求侧的 uri、args、body、header 或 cookie 特征。按规则要求，不得猜测，必须输出 SKIP。 |
| CVE-2023-22719 | SKIP | HIGH | CVE-2023-22719 是 GiveWP 的 CSV 公式注入漏洞（CWE-1236），问题出在导出 CSV 时未对公式元素进行中和，不在请求解析环节。材料只给出产品、版本和漏洞类型，没有提供任何请求侧端点、参数名或高特异 payload 片段（PoC 明确标注 No PoCs from references），因此无法在 uri、args、body、header、cookie 中锚定可区分 |
| CVE-2023-23796 | SKIP | HIGH | 材料仅说明 WordPress 插件 Form Builder / Create Responsive Contact Forms <= 1.9.9.0 存在 CSV 公式注入（CWE-1236），未提供具体端点、表单字段、参数名或 PoC 载荷；仅凭 =、+、-、@ 等公式起始字符无法形成高特异请求指纹，规则需依赖猜测，故跳过。 |
| CVE-2023-24410 | SKIP | HIGH | 给定材料只包含 CVE 描述、版本影响范围（Fluent Forms <= 4.3.25）和通用参考页面文本，未提供任何请求侧可锚定特征：没有受影响端点（如具体 WordPress 路由或 admin-ajax action）、没有易受攻击的参数名、也没有 SQL 注入 payload 片段或编码形态。参考材料自身还明确写着 “No PoCs from references.”，而 github- |
| CVE-2023-25700 | SKIP | HIGH | 给定材料仅说明 Tutor LMS <= 2.1.10 存在未认证 SQL 注入，未提供任何端点、参数名、请求方法或 PoC payload，且明确标注“No PoCs from references”。无法依据材料确定具体的路径/参数/payload 指纹；按规则要求不得仅按 method/content_type 或泛化路径拦截，也不得猜测，因此输出 SKIP。 |
| CVE-2023-25800 | SKIP | HIGH | 给定材料仅说明 Tutor LMS <= 2.2.0 存在 SQL 注入（CWE-89），未提供具体易受攻击的端点、参数名、请求方法或 PoC payload；trickest 材料明确标注“No PoCs from references.”，Patchstack 页面标题也未给出可用的请求侧特征。因此无法在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的规则，按规则要求输出 SKI |
| CVE-2023-26015 | SKIP | HIGH | 材料仅说明 MapPress Maps for WordPress <= 2.85.4 存在需认证的 SQL 注入漏洞，未提供受影响端点、请求参数、PoC payload 或任何可用于请求侧匹配的特征；无法在遵守“锚定具体端点或高特异 payload 指纹”的要求下构造规则，因此 SKIP。 |
| CVE-2023-28748 | SKIP | HIGH | 材料只说明 WordPress 插件 Copy or Move Comments <= 5.0.4 存在 SQL 注入（CWE-89），未给出任何 PoC 请求、受影响的插件端点（如 admin-ajax action、admin 页面 slug）、注入参数名或 payload 指纹。参考的 trickest/0xMarcio/pocindex 条目均标注 'No PoCs from refere |
| CVE-2023-28777 | SKIP | HIGH | 材料仅确认 LearnDash LMS <= 4.5.3 存在 SQL 注入，并指出攻击者需要 Contributor 权限，但未提供任何 PoC、请求端点、参数名、payload 形态或可区分的请求侧指纹。由于无法确定具体端点或高特异 payload，按规则要求不能猜测拦截条件，也无法构造可验证的 attack/normal 测试请求。 |
| CVE-2023-31212 | SKIP | HIGH | 材料仅说明 WordPress Contact Form Entries 插件（<=1.3.0）存在认证后的 SQL 注入，但未给出任何端点路径、易受攻击参数名、PoC 请求或 payload 片段；trickest/0xMarcio 条目明确写 'No PoCs from references'。无法在不猜测的前提下确定请求侧特征（uri/args/body 指纹），按规则要求输出 SKIP。 |
| CVE-2023-33927 | SKIP | HIGH | 材料只说明 WordPress MPG 插件 (multiple-pages-generator-by-porthas) <= 3.3.19 存在 SQL 注入，未给出任何请求侧细节：没有受影响端点/动作名 (如 admin-ajax action、REST 路由、插件页面 slug)、没有注入参数名、没有 PoC payload 片段。trickest 与 pocindex 条目明确标注 'No |
| CVE-2023-34383 | SKIP | HIGH | 给定材料只说明 WordPress 插件 WP Project Manager <= 2.6.0 存在 SQL 注入漏洞，未提供受影响的具体端点、参数名或高特异性 payload 指纹；PoC 部分明确标注“No PoCs from references.”，缺乏可确定请求侧特征的证据，无法构造锚定端点或 payload 指纹的规则，因此按材料不足要求输出 SKIP。 |
| CVE-2023-35910 | SKIP | HIGH | 给定材料仅说明 WordPress Quasar form 插件 <= 6.0 存在 SQL 注入漏洞，未提供可利用端点、请求参数、SQL 注入 payload 或任何请求侧特征；PoC 部分明确标注“No PoCs from references.”，因此无法在不猜测的情况下构造锚定端点或高特异 payload 的规则。 |
| CVE-2023-35911 | SKIP | LOW | 材料仅说明 WordPress 插件 Contact Form Generator <= 2.6.0 存在 SQL 注入，未提供 PoC、可利用端点、受影响参数或请求侧 payload 指纹，无法据此构造锚定端点的请求条件；按规则要求不猜测。 |
| CVE-2023-36508 | SKIP | HIGH | 材料仅说明 Contact Form to DB 插件存在 SQL 注入，未提供可利用端点、参数名或 SQL payload 特征；无法在不猜测的前提下构造锚定具体端点或高特异 payload 的请求侧规则。 |
| CVE-2023-36529 | SKIP | HIGH | 材料仅说明 WordPress Houzez CRM 插件 <=1.3.4 存在 SQL 注入，未提供受影响端点、请求参数、HTTP 方法或 PoC payload，无法锚定具体端点或高特异 payload 指纹；按规则不得猜测请求侧特征。 |
| CVE-2023-36677 | SKIP | HIGH | 给定材料仅说明 WordPress 插件 SP Project & Document Manager <= 4.67 存在 SQL 注入漏洞，未提供具体可利用端点、易受攻击参数、请求方法或 PoC payload。无法在不猜测的情况下构造锚定具体端点或高特异 payload 指纹的请求侧规则。 |
| CVE-2023-41652 | SKIP | HIGH | 材料仅说明 RSVPMaker <= 10.6.6 存在未认证 SQL 注入，未给出可利用端点、请求参数、HTTP 方法或任何 PoC payload 指纹。无法在不猜测的情况下锚定具体端点或高特异 payload，因此不生成规则。 |
| CVE-2023-41685 | SKIP | HIGH | 材料仅说明 WordPress 插件 Woocommerce Support System <= 1.2.1 存在 SQL 注入（CWE-89），未给出任何受影响端点、参数名或 PoC payload。trickest 条目明确标注 'No PoCs from references.'，Patchstack 页面仅有风险描述与版本信息。缺少请求侧可锚定的特征，无法在不猜测的前提下构造符合要求的规则 |
| CVE-2023-45001 | SKIP | HIGH | 材料仅说明 Seriously Simple Stats <= 1.5.0 存在 SQL 注入（CWE-89），未给出受影响的端点、参数名、请求方法或任何 PoC payload。参考链接与 trickest/0xMarcio 条目均标注 'No PoCs from references'，Patchstack 页面也只有通用风险描述。缺少可锚定的端点或高特异 payload 指纹，按约束不得仅凭 |
| CVE-2023-45046 | SKIP | HIGH | 材料只说明 Pressference Exporter <= 1.0.3 存在 SQL 注入（CWE-89），没有给出受影响端点、易受攻击的参数名或任何 PoC payload。无法据此确定可锚定的请求侧特征（如特定 admin-ajax action、导出接口路径或参数指纹），按规则禁止仅凭泛化路径或 method/content_type 猜测拦截，故输出 SKIP。 |
| CVE-2023-45055 | SKIP | HIGH | 材料仅说明 WordPress MStore API 插件 <= 4.0.6 存在 SQL 注入（CWE-89），未提供任何可利用的具体端点、参数名、请求方法或 PoC payload；参考链接中的内容也只是漏洞概述。因此无法确定高特异的请求侧特征，按规则不得猜测，应输出 SKIP。 |
| CVE-2023-45069 | SKIP | HIGH | 材料仅说明 WordPress Video Gallery 插件存在 SQL 注入及受影响版本，未提供具体易受攻击端点、参数名、请求方法或 PoC payload，无法在不猜测的情况下构造锚定端点和 payload 指纹的请求侧规则。 |
| CVE-2023-45074 | SKIP | HIGH | 材料仅说明 WordPress Advanced Page Visit Counter 插件（<=7.1.1）存在 SQL 注入，且 PoC 部分明确写有“No PoCs from references”。材料中没有给出易受攻击的具体端点、参数名、注入位置的请求侧特征或 payload 片段，因此无法在不猜测的前提下构造锚定具体端点或高特异指纹的规则。 |
| CVE-2023-45657 | SKIP | HIGH | 材料仅说明 Nexter <= 2.0.3 存在需 Subscriber+ 认证的 SQL 注入，且注入点涉及 'to' 和 'from' 参数；未提供具体端点路径、请求方式、参数格式或可用的高特异 payload 指纹，因此无法在不猜测的情况下构造锚定端点或 payload 的请求侧规则。 |
| CVE-2023-46084 | SKIP | HIGH | 材料只说明 WordPress Icons Font Loader <= 1.1.2 存在订阅者 SQL 注入，未提供漏洞端点、参数名或 PoC 请求/Payload 片段，无法确定请求侧特征；按要求不得猜测，因此跳过。 |
| CVE-2024-1739 | SKIP | HIGH | 该 CVE 属于服务端业务逻辑缺陷：注册接口在校验邮箱地址时未进行大小写归一化，因此攻击者可以用大小写不同的同一邮箱创建多个账号。该缺陷的请求侧特征仅涉及注册接口的 email 字段，而该字段中包含大小写混合字符在正常注册中也很常见，例如 Abc@gmail.com。材料没有给出具体的注册端点路径、参数名或能够唯一标识攻击的高特异 payload 指纹；如果根据邮箱中出现大写字母来拦截，就会大面积 |
| CVE-2024-3379 | SKIP | HIGH | CVE-2024-3379 属于服务端授权逻辑缺陷：一个 Member 角色的用户可以重新生成自己没有权限的项目的私钥。现有材料只描述了权限越权行为，没有给出可观测的具体端点路径、请求方法、参数名或高特异性 payload 指纹；修复提交链接的内容也未被提供。仅凭 method 或 content_type 无法区分该恶意请求与合法请求，按规则若要拦截就必须猜测端点，因此输出 SKIP。 |
| CVE-2024-3501 | SKIP | HIGH | 该漏洞是响应侧信息泄露: 服务端在 GET /v1/users/me 与 GET /v1/users/me/org 的响应中返回单次使用令牌, 请求本身是正常已认证的 GET 请求, 材料中没有任何恶意请求侧 payload、参数或指纹。若仅按端点路径拦截, 会误伤所有正常用户的这两个接口, 无法区分攻击与正常流量, 且 WAF 请求侧规则无法检测响应体泄露。材料不足以确定可用于拦截的请求侧特征, |
| CVE-2024-5982 | SKIP | HIGH | 给定材料只描述了后端函数（load_chat_history、get_history_names、load_template）存在路径遍历及 os.path.join 拼接问题，未提供可观测的 HTTP 路由、参数名、上传字段或 PoC 请求片段，无法确定请求侧的高特异端点或 payload 指纹，规则只能猜测 method/content_type 或泛化路径，不符合要求。 |
| CVE-2024-7475 | SKIP | HIGH | 材料只说明 Lunary 1.3.2 的 SAML 配置可在未授权情况下被更新，属于访问控制缺陷；但未提供具体更新端点、HTTP 方法、参数名或请求体结构。没有可锚定的请求侧特征，若据此生成规则只能猜测端点或泛化拦截，不符合规则锚定要求。 |
| CVE-2026-124096 | SKIP | HIGH | 材料仅提供漏洞描述和仓库链接。描述称 Microsoft Windows Search Component 存在堆缓冲区溢出，但未给出触发该漏洞的 HTTP 端点、请求方法、参数、请求体或 payload 指纹；PoC 证据只描述 SharePoint Server 的只读版本检查（on-server PowerShell + remote version check），不是可利用的请求侧特征。因 |
| CVE-2026-137296 | SKIP | HIGH | 材料只给出“HPE Networking Central On-Premises (COP) 的 API 存在认证绕过”这一概括性描述，未提供任何受影响的 API 端点路径、参数名、请求头或 PoC 载荷片段；引用的 GitHub 片段仅为 CVE JSON 元数据与 README 标题，无请求侧特征。依据规则要求，无法锚定具体端点或高特异 payload 指纹，按 method/content_ |
| CVE-2026-137297 | SKIP | HIGH | 材料只有 CVE 元数据与通用描述（API 端点命令注入），未给出具体端点路径、参数名或任何请求侧 payload 指纹；PoC 片段中也没有可利用的请求样本。按约定不得猜测端点或仅按 method/content_type 拦截，故无法构造满足锚定要求的规则。 |
| CVE-2026-137300 | SKIP | HIGH | 材料只描述了 HPE Networking Central On-Premises 在“session handling”中存在认证绕过漏洞，PoC 片段也只有 CVE 元数据（cveId、assignerOrgId、timestamp、state 等），未提供任何具体的请求端点、参数名、Cookie/会话字段、payload 特征或请求侧指纹。规则要求必须锚定具体端点或高特异 payload 指 |
| CVE-2026-138442 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-145459 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-146849 | SKIP | HIGH | 材料只说明 Anchore Enterprise 6.4.0 之前版本的 catalog service 在添加镜像或创建仓库订阅时，未校验容器镜像仓库返回的值，因此恶意 registry 可通过构造的 manifest list 触发 OS 命令注入（CWE-78）。材料没有给出任何请求侧可观测特征：既没有受影响端点路径，也没有 manifest list 注入载荷、命令分隔符或编码形态的 Po |
| CVE-2026-151898 | SKIP | HIGH | 材料仅描述攻击者通过在扫描的目标内容中植入提示指令，诱导 worker 模型调用未沙箱化的 Norma Monitor 工具；未给出可关联到具体请求路径、参数、请求体或载荷指纹的 HTTP 特征。若仅按 method/content_type 或泛化路径制定规则，就会违反要求，因此规则证据不足。 |
| CVE-2026-155111 | SKIP | LOW | CVE 描述只说明 AWV 组件存在不安全的 Web 服务器配置，导致攻击者可以执行预先放置（pre-staged）的恶意内容；材料没有给出具体的易受攻击端点、参数名、文件路径或请求侧 payload 指纹，PoC 片段也只包含元数据和 README 标题，没有实际的 HTTP 请求特征。无法在不作猜测的前提下构造能锚定该漏洞的规则；而且这种预置内容执行的问题可能并非单次请求内容所能识别。 |
| CVE-2026-155356 | SKIP | HIGH | 材料只说明漏洞位于 MarkdownPreview 组件，并且需要已认证且具有 EDIT_METADATA 权限的用户通过 book descriptions 或导入的 EPUB metadata 注入 iframe srcdoc；材料没有给出可观测的请求端点、参数名、JSON 字段结构，也没有给出具体的 PoC 请求或 payload 样本，因此无法在不猜测的前提下构造高特异的请求侧规则。 |
| CVE-2026-155815 | SKIP | HIGH | 材料只说明漏洞存在于 streamable-http/sse 传输，默认监听 0.0.0.0:8000，并暴露未鉴权的 run_python_code 工具；但没有给出任何实际 HTTP 请求的端点路径、MCP 握手/JSON-RPC 请求体结构、参数名或 PoC 请求片段。无法仅凭现有材料确定高特异性的请求侧规则，贸然匹配工具名可能误报，因此按规则要求输出 SKIP。 |
| CVE-2026-155967 | SKIP | HIGH | 材料仅说明受影响组件、函数名及参数名，未给出具体 HTTP 请求、参数位置（query/body）、action 参数、编码形式或可利用的命令注入分隔符；无法在不猜测的情况下构造满足端点锚定与测试要求的规则。 |
| CVE-2026-155968 | RULE | MEDIUM | CVE 明确指出 mainfunction.cgi 的 delete_wlan_profile 通过 profile_number/previous_number 造成 OS 命令注入；规则锚定该 CGI，并检测这两个参数值中的命令分隔/替换字符，同时覆盖 URL 编码与字面形态，查询串和请求体均覆盖。 |
| CVE-2026-155970 | SKIP | HIGH | 材料明确披露了受影响的端点文件 mhs_diagnose.cgi 和参数 diagAddr，但没有给出可确认的 PoC 请求，包括 HTTP 方法、参数编码方式、命令注入分隔符或具体 payload。因此无法仅凭现有材料构造出高特异、低误报的请求侧规则；按约束不进行猜测。 |
| CVE-2026-155988 | SKIP | HIGH | 材料仅描述 Linksys MR6350 的 /usr/sbin/offline-notifier.cron 存在 OS 命令注入，未给出任何 HTTP 端点、请求参数名、注入负载或编码形态，无法确定请求侧高特异特征，按规则要求不得猜测。 |
| CVE-2026-155989 | SKIP | HIGH | 材料仅表明 Linksys MR6350 的 /usr/sbin/sct_server 存在可远程利用的 OS 命令注入，未提供任何 HTTP 端点、请求参数、payload 片段或触发条件；无法仅凭该信息确定请求侧的端点或高特异特征，按要求不应猜测，因此跳过。 |
| CVE-2026-155991 | SKIP | HIGH | 材料仅说明 Linksys MR6350 固件更新组件 /usr/sbin/fwcc 的 verify_linksys_header 存在密码学签名校验不当，未提供任何 HTTP 端点、请求头/参数/请求体格式、固件包指纹或 PoC 请求片段，无法在不猜测的情况下确定请求侧特征并锚定规则。 |
| CVE-2026-156004 | SKIP | HIGH | 该漏洞是 OIDC 登录回调中的服务端身份匹配逻辑缺陷：PinePods 仅按未验证的 email 声明匹配本地账户，未校验 email_verified 或 OIDC subject。攻击者构造恶意身份的方式是在其 IdP 账户中把 email 设成受害者地址，然后走标准 OIDC 授权码/回调流程；这些差异存在于 IdP 签发的 ID Token 声明里，而不在到达 PinePods 的 HT |
| CVE-2026-156008 | RULE | MEDIUM | The CVE identifies the vulnerable endpoint /website/index.php, the updatesource/updatecontent actions, and the PAGE_CONTENT parameter. The described bypass is a PHP open tag split around a head sectio |
| CVE-2026-156016 | REJECT | HIGH | The advisory explicitly identifies PATCH /api/settings/email/{id} as the vulnerable endpoint. Anchoring on the PATCH method plus the endpoint path blocks unauthorized SMTP settings changes without rel / attack 与 normal 测试请求完全相同 |
| CVE-2026-156018 | SKIP | HIGH | 材料仅说明密码重置链接由 Host 头拼接且 TrustHosts 被禁用，未给出 ForgotPasswordController 的具体路由、请求方法或参数名。仅凭 Host 头或泛化的密码重置路径无法形成高特异、低误报的请求侧规则，因此不足以确定可锚定的请求特征。 |
| CVE-2026-156020 | SKIP | HIGH | 材料仅描述 Birkly CMS 服务端 MCP cms_admin_action 工具的授权校验缺陷（只读 MCP key 可执行写/管理动作），未给出该工具的 HTTP 端点路径、请求方法、JSON-RPC/MCP 报文结构、参数名或任何请求侧 payload 指纹；两处源码引用（cms_mcp_admin.php#L325-L360、#L367-L382）的抓取内容只有 GitHub 页面模 |
| CVE-2026-156112 | RULE | MEDIUM | 材料给出了可利用的括号化 IPv6 请求载荷（[::1]、[::ffff:169.254.169.254]、[::ffff:127.0.0.1]），但未披露具体 ToolJet 端点或参数位置；因此用高特异性的载荷特征来匹配 args/body，并同时覆盖括号、冒号及点的 URL 编码形态。 |
| CVE-2026-156125 | SKIP | HIGH | 材料只说明 login_remote_user_header_name 可配置为任意以 HTTP_ 为前缀的 $_SERVER 键，未给出实际配置的头名、头值或完整 PoC 请求。由于攻击头名由部署配置决定，无法在不猜测的情况下写出高特异的 header 指纹；若仅按 GET /login 拦截，会误伤正常登录请求。 |
| CVE-2026-156144 | SKIP | HIGH | 材料只说明已认证的超级用户可在自定义 CSS 中利用 image-set()/image() 与属性选择器外带 CSRF token，但未提供 show_custom_css() 对应的具体 HTTP 路由、参数名、请求方法或可验证的 PoC 载荷；如果仅根据 body 中出现 image-set()/image() 或属性选择器来建立规则，就会误拦正常 CSS，而如果猜测端点或参数，又违反“不猜 |
| CVE-2026-156191 | SKIP | HIGH | 材料仅披露受影响组件 arc_mix_cgi、函数 IsUserAuthenticated 及参数名 Instance，未提供可访问的 HTTP 端点、请求方法、参数所在位置（查询串/请求体/Header）或溢出 payload 指纹。无法在不猜测的前提下构造满足端点锚定或高特异 payload 指纹要求的规则。 |
| CVE-2026-156196 | SKIP | HIGH | 材料只给出了受影响的端点 /cgi-bin/cstecgi.cgi、函数 UploadCustomModule 和参数名 File，但没有公开 PoC 的 HTTP 请求样例，无法确认该函数名或参数名会以何种形式出现在 args 或 body 中；仅凭端点路径拦截会形成宽泛阻断，因此不生成规则。 |
| CVE-2026-156197 | SKIP | HIGH | 给定材料只说明 TOTOLINK N600R 的 setDiagnosisCfg 函数在处理 ipDoamin 参数时存在 OS 命令注入，但没有提供可确定请求侧特征的 HTTP 端点路径、请求方法、参数所在位置（query 或 body）或具体注入 payload；因此无法在不猜测的情况下编写锚定具体端点或高特异 payload 指纹的规则。 |
| CVE-2026-156211 | SKIP | HIGH | 材料只说明 /cgi-bin/cstecgi.cgi 的未知功能在操纵参数 p 时导致认证不当，未给出具体参数值、请求方法、请求体或可区分正常请求的 payload 指纹。仅按端点加参数名 p 拦截过于泛化，无法满足锚定高特异 payload 的要求。 |
| CVE-2026-156212 | SKIP | HIGH | 材料仅披露受影响文件 /cgi-bin/cstecgi.cgi、函数 setDiagnosisCfg 及参数 ip 存在栈溢出，PoC 片段未给出实际 HTTP 请求、参数传递方式（如 topicurl/JSON 字段名）、Content-Type 或具体溢出 payload，无法在不猜测的情况下构造同时命中攻击请求且不误伤正常请求的高特异规则。 |
| CVE-2026-156215 | SKIP | HIGH | 材料只说明受影响函数为 anweb 组件中的 action_ping/action_traceroute、可控参数为 I/s，但未给出实际请求端点路径、HTTP 方法、参数所在位置（查询串或请求体）以及具体注入 payload 的编码形态。无法据此锚定具体端点或高特异 payload 指纹；按约束不得猜测，故输出 SKIP。 |
| CVE-2026-156218 | SKIP | HIGH | 给定材料只说明了函数 get_merge_ipaddr 存在栈溢出漏洞以及版本和组件信息，未提供触发该漏洞的 HTTP 端点、参数名、请求方法或具体载荷片段，因此无法依据请求侧特征构造既锚定具体端点或高特异载荷、又不会误拦正常请求的规则。 |
| CVE-2026-156226 | SKIP | HIGH | 材料仅指出 Netis NC63 3.0.0.3327 的 netis.cgi 中 FUN_00402f84 存在栈缓冲区溢出，且参考仓库目录名为 09-base64-encoder-stack-overflow；但未提供实际 HTTP 请求方法、路径、参数名、Content-Type 或 PoC 载荷片段，无法锚定具体端点或高特异 payload 指纹，按规则要求不应猜测。 |
| CVE-2026-156232 | SKIP | HIGH | 材料只给出设备侧文件路径 /www/cgi-bin/cstecgi.cgi、内部函数名 UploadCustomModule 和参数名 File；引用的 GitHub 页面正文只包含导航内容，未包含任何 HTTP 请求样例，因此无法确定方法、请求路径、查询串或请求体字段名、参数编码及上传文件特征。若仅按 cstecgi.cgi 路径或函数名匹配，会属于猜测并可能误拦正常 CGI 请求，因此不足以构 |
| CVE-2026-156239 | SKIP | HIGH | 材料只披露了受影响的函数 BTRequestGetSmartConnectStatus、文件 /etc/init.d/run_central.sh、组件 JNAP Action Handler 和参数 pin，没有给出可访问的 HTTP 端点、JNAP action 名称或请求头、请求方法，也没有给出 pin 参数的位置和 payload 形态；因此，在不猜测的前提下，无法构造出锚定具体端点和 p |
| CVE-2026-156240 | SKIP | HIGH | 材料仅说明漏洞位于 Linksys Velop LN1100 的 JNAP Action Handler 中，受影响函数为 BTRequestStartSmartConnectClient，文件为 /etc/init.d/run_central.sh，参数 setupAP 存在 OS 命令注入；但未提供可观测的 HTTP 端点路径、JNAP 请求体结构、参数编码形式或具体命令注入 payload  |
| CVE-2026-156245 | SKIP | MEDIUM | 材料只说明 TRENDnet TEW-921DAP 的 /www/cgi/ssi（Action Dispatcher 组件）存在“missing authentication”（缺失认证），未提供任何可区分请求侧的特征：没有 PoC 请求报文、没有参数名、没有 action 取值、没有 payload 指纹。该缺陷本质是访问控制缺失，任何到达该端点的请求都可能“认证缺失即成功”，无法用 uri/a |
| CVE-2026-156256 | SKIP | HIGH | 该漏洞位于 Linksys Velop LN1100 的 /usr/bin/btsetup 中 BLE btsetup Provisioning GATT Service 的 sub_13778 函数：攻击者通过篡改 GATT 参数 X-JNAP-Authorization 触发 OS 命令注入。该攻击入口是蓝牙 GATT 特征值写入，不属于 HTTP 请求。材料中没有提供任何 HTTP 端点、路 |
| CVE-2026-156281 | SKIP | HIGH | 材料仅说明 shttpd 对参数 t/p 的处理存在 improper authentication，未提供具体 HTTP 端点、请求方法、参数值或 PoC 请求；因此无法锚定具体端点或高特异 payload 指纹，按规则不得猜测。 |
| CVE-2026-156338 | SKIP | LOW | 给定材料只表明 TOTOLINK A950RG 的 setPortForwardRules 函数存在由 Comment 参数导致的栈缓冲区溢出，但没有公开任何 HTTP 请求路径、请求方法、参数名大小写或编码形式、Content-Type 以及可形成高特异指纹的 payload；PoC 片段仅显示仓库文件头部，截断于 116 lines (83 loc) 4.21 KB 等元数据，未包含实际请求或 |
| CVE-2026-156347 | SKIP | HIGH | The materials describe an OS command injection inside the device-side binary /bin/cloudupdate_check (function parse_upgserver_info), reached by manipulating the magicid/url fields of an upgrade-server |
| CVE-2026-156354 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156530 | SKIP | HIGH | 材料只说明了 webhook JavaScript 模板校验器的沙箱逃逸机理：通过回调参数遮蔽 globalThis 和 Reflect，并在允许的方法名下重新绑定内置对象。材料没有给出具体 HTTP 端点、参数名、请求体结构或可用的 payload 指纹。若只匹配 globalThis、Reflect 等通用标识符，正常模板也会被误拦；按照约束，不能猜测端点，也不能做泛化拦截，因此无法构造一条既 |
| CVE-2026-156587 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156589 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156766 | SKIP | HIGH | 该漏洞位于 atari800 客户端：libcurl 下载压缩包后，Download_And_Extract() 在解压时发生堆溢出，触发点在 HTTP 响应体（ZIP 条目头中的 compressed/uncompressed size 字段），而不在请求侧。攻击者只需托管恶意 ZIP，受害客户端发出的是普通下载请求，没有特定端点、参数或请求体指纹。材料未给出任何请求侧特征（无路径、无查询参数、 |
| CVE-2026-156833 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156901 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156911 | ERROR | - | LLM 调用失败 (第 1 次, 下轮重试): LLM 响应非 JSON: OK
 |
| CVE-2026-156925 | REJECT | HIGH | 材料已明确指出，未认证的请求可以直接访问 Spring Boot Actuator 端点，并且特别指出 /actuator/logfile 会泄露明文 super-master 密码；因此，针对该具体端点的路径特征拦截有充分依据。 / AND 至少需要 2 个子条件 |
| CVE-2026-156926 | REJECT | MEDIUM | 材料明确给出提权请求为 POST /api/v1/user/roles；可锚定该具体端点与方法，但材料未提供角色授予请求体字段或 MASTER 角色 ID 的固定格式，因此不添加依赖猜测的 body/args 条件。 / attack 与 normal 测试请求完全相同 |
| CVE-2026-156935 | SKIP | HIGH | 该漏洞位于 SModelS 自定义数据库服务器的 socket 协议中，攻击者通过原始查询包触发，并不经由 HTTP 请求。现有材料没有提供 HTTP 端点、URI、查询参数、请求体、请求头或 Cookie 层面的可利用特征，因此无法构造符合 NginxGuard 内联 HTTP 条件且能锚定具体端点或高特异 payload 的规则。 |
| CVE-2026-156936 | SKIP | MEDIUM | CVE-2026-156936 是 liquidpy 库内部的模板沙箱逃逸（_get_prop() 通过 getattr() 绕过属性限制），属于库/模板层缺陷，而非某个具体 HTTP 端点或参数的行为。给定材料只说明可用 attr/map/where/sort/reject 过滤器触达 __class__、__subclasses__、__globals__ 等 dunder 属性，但没有给出任 |
| CVE-2026-156963 | SKIP | HIGH | 该漏洞是 Android 应用 WebToApp 内的客户端 JavaScript 桥接授权缺陷：任何已加载页面（攻击者页面或 iframe）都可调用 WtaExtBridge 暴露的 nativeFetch()/getCookies()/setCookieValue()。缺陷位于客户端 WebView 与 JS 接口，不涉及服务端 HTTP 端点、参数或请求体特征；所给材料（CVE 元数据与仓库 |
| CVE-2026-156964 | SKIP | HIGH | 该 CVE 属于 VNC 服务暴露与硬编码口令的部署配置缺陷，不是 HTTP 请求侧漏洞；给定材料未提供可用的 HTTP 端点、URI、查询参数、请求体或请求头指纹，也未给出硬编码密码或 VNC 协议载荷。NginxGuard 的内联条件仅能匹配 HTTP 请求，若强行按 method/content_type 或泛化路径生成规则，只会误报，因此材料不足，不生成规则。 |
| CVE-2026-19236 | SKIP | HIGH | 材料仅为 CVE 描述与 cvelistV5/NVD 元数据，无具体端点、参数名或请求侧 payload 片段；虽提及 SQL 注入导致命令执行，但无法确定任何高特异 URI/args/body/header 指纹，按规则要求不足以构造锚定具体端点或 payload 的规则。 |
| CVE-2026-59090 | SKIP | HIGH | 该漏洞位于 GIMP 的本地 PSD 文件格式插件中，触发方式是用户打开特制的 .psd 文件，触发条件属于文件解析过程中的整数下溢，与 HTTP 请求中的端点、参数或 payload 指纹无关。材料未提供任何可用于 HTTP 请求侧检测的特征，因此无法构造可靠的 WAF combo 规则。 |
| CVE-2026-85472 | SKIP | HIGH | 该漏洞是 Quay 代理缓存与仓库镜像 worker 在处理上游 registry 返回的 WWW-Authenticate realm 时发生的二阶 SSRF；攻击面在于上游 registry 的响应头及其后续 token 请求，而不是客户端入站请求中的可识别端点或 payload。给定材料未提供可被 WAF 检查的请求侧特征，如特定 Quay API 路径、查询参数、请求体指纹或可区分的请求头 |
| CVE-2026-95792 | SKIP | HIGH | 材料只说明 HPE IceWall MFA（4.0 之前版本）存在经由抓包重放实现的认证绕过（CWE-294），没有给出任何具体端点、请求参数、请求体或载荷指纹。重放已捕获流量属于通用行为：任何合法登录流量被原样重放后都可能命中，规则无法在不误伤正常请求的前提下锚定请求侧特征，因此不能据此生成 WAF 规则。 |

> 草稿仅写入 report/llm/2026-12-22/, 需人工审核后转入 rule-config/combo.jsonl; 本工具不直接改检测规则。
