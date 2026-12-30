# nuclei2combo 转换报告

| 模板 | 状态 | 说明 |
|---|---|---|
| `CVE-2026-102738` | **HIGH** | 端点锚定: /images | 指纹: traversal | 请求: http[1]#0/2 |
| `CVE-2026-108107` | **HIGH** | 端点锚定: /radius.php | 指纹: sqli-sleep | 请求: http[2]#0/3 |
| `CVE-2026-11964` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — WP 插件类需看 payload 位置: 有指纹可拦, 纯枚举类不可 |
| `CVE-2026-150156` | **HIGH** | 端点锚定: /archiver | 指纹: traversal | 请求: http[1]#0/2 |
| `CVE-2026-156125` | SKIP | 利用请求无请求侧指纹 (响应侧判定型漏洞) — 纯逻辑/信息泄露 |
