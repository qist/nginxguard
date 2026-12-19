# nuclei2combo 转换报告

| 模板 | 状态 | 说明 |
|---|---|---|
| `CVE-2017-16651` | **MEDIUM** | 端点锚定: / | 指纹: lfi-passwd | 请求: http[1]#0/3 |
| `CVE-2019-1003005` | **HIGH** | 端点锚定: /descriptorByName/org.jenkinsci.plugins.scriptsecurity.sandbox.groovy.SecureGroovyScript/checkScript | 指纹: groovy-ast | 请求: http[2]#0/4 |
| `CVE-2021-24908` | **HIGH** | 端点锚定: /wp-admin/admin.php | 指纹: xss-event | 请求: http[1]#0/2 |
| `CVE-2021-45788` | **HIGH** | 端点锚定: /test/case/list/1/10 | 指纹: sqli-sleep | 请求: http[2]#0/3 |
| `CVE-2022-1547` | **HIGH** | 端点锚定: /wp-admin/admin.php | 指纹: xss-event | 请求: http[1]#0/2 |
| `CVE-2023-54357` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — 纯逻辑/信息泄露 |
| `CVE-2025-13780` | **HIGH** | 端点锚定: /file_manager/filemanager | 指纹: psql-meta | 请求: http[7]#0/12 |
| `CVE-2026-112363` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — 纯逻辑/信息泄露 |
| `CVE-2026-116165` | **HIGH** | 端点锚定: /parse | 指纹: parse-schema | 请求: http[1]#0/2 |
| `CVE-2026-118421` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — WP 插件类需看 payload 位置: 有指纹可拦, 纯枚举类不可 |
| `CVE-2026-137189` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — 纯逻辑/信息泄露 |
| `CVE-2026-145179` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — 信息泄露类: 漏洞在响应内容, 利用请求通常与正常流量无差异; WP 插件类需看 payload 位置: 有指纹可拦, 纯枚举类不可 |
| `CVE-2026-61689` | **HIGH** | 端点锚定: /rest/wikis/xwiki/query | 指纹: hql-injection | 请求: http[2]#0/3 |
| `CVE-2026-77790` | **HIGH** | 端点锚定: /wp-admin/admin.php | 指纹: sqli-sleep | 请求: http[1]#0/2 |
