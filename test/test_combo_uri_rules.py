#!/usr/bin/env python3
"""combo.jsonl uri 类规则归一化语义测试 (公共规则库回归, 无第三方依赖).

引擎视角约定 (nginxguard/caddyguard 一致):
  uri = nginx $uri / Go r.URL.Path = 客户端原始路径经一次 URL 解码后的值, 不含查询串
  contains/re 默认忽略大小写; 双编码残留 (%25xx -> %xx) 与 IIS %uXXXX 残留以字面量出现在 uri 中
覆盖:
  - CVE-2026-105519 (单/双编码 %3f; 裸 ..? 形态说明: 裸 ? 在请求行即被拆为查询串,
    引擎不会在路径中看到, 该形态不可利用, 故无此用例)
  - CVE-2026-142748 三条规则 (字面 / 双编码残留 / IIS %uXXXX 残留 分层覆盖)

注意: 测试断言必须用 json.loads 解析出的规则值 (引擎实际正则), 不可手写正则——
转义层数 (文件 -> JSON -> 正则) 极易出错, 手写值可能偏离引擎行为。

运行: python3 test/test_combo_uri_rules.py
"""
import json
import os
import re
import sys
from urllib.parse import unquote

PATH = os.path.join(os.path.dirname(__file__), '..', 'rule-config', 'combo.jsonl')


def load_rules():
    rules = {}
    for line in open(PATH, encoding='utf-8'):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        o = json.loads(line)
        rules[o['id']] = o['if']
    return rules


def match_cond(cond, uri):
    """模拟引擎对单个条件的求值; 返回 None 表示该条件不在本测试模拟范围 (非 uri 条件)。"""
    if isinstance(cond, list):
        op, subs = cond[0], cond[1:]
        results = [match_cond(c, uri) for c in subs]
        if any(r is None for r in results):
            return None
        if op == 'AND':
            return all(results)
        if op == 'OR':
            return any(results)
        if op == 'NOT':
            return not results[0]
        if op == 'AT_LEAST':
            return sum(1 for r in results if r) >= int(subs[0])
        raise ValueError('unsupported op: %s' % op)
    if isinstance(cond, str):
        return None  # L1 检测器叶子 (url/post/...) 需要真实规则扫描, 不在纯 uri 测试范围
    if cond.get('cond') != 'uri':
        return None
    op = cond.get('op', 're')
    val = cond['value']
    if op == 'contains':
        return val.lower() in uri.lower()
    if op == 'prefix':
        return uri.lower().startswith(val.lower())
    if op == 're':
        flags = re.I if not cond.get('case_sensitive') else 0
        return bool(re.search(val, uri, flags))
    if op == 'eq':
        return uri == val
    raise ValueError('unsupported op: %s' % op)


def rule_blocks(rules, rid, uri):
    """AND/OR 组合求值; 返回 None 表示含超范围条件。"""
    conds = rules[rid]
    results = [match_cond(c, uri) for c in conds[1:]]
    if any(r is None for r in results):
        return None
    return all(results) if conds[0] == 'AND' else any(results)


CASES = [
    # CVE-2026-105519: cookieless token /(x( + ../? 穿越形态
    ('CVE-2026-105519 IIS auth bypass', '/(x(1))/winsxs/..?aspx', True),
    ('CVE-2026-105519 IIS auth bypass', '/(x(1))/winsxs/..%3f.aspx', True),   # 双编码: 解码一次剩字面 %3f
    ('CVE-2026-105519 IIS auth bypass', '/(x(1))/..%3f', True),
    ('CVE-2026-105519 IIS auth bypass', '/(x(abc))/default.aspx', False),
    ('CVE-2026-105519 IIS auth bypass', '/page.aspx', False),
    ('CVE-2026-105519 IIS auth bypass', '/(x(1))/normal/path', False),        # cookieless 但无穿越
    ('CVE-2026-105519 IIS auth bypass', '/a/../?x=1', False),                 # 裸 ? 拆为查询串, 引擎不会看到
    # NemesIIS r1: .aspx + /.../ 多点段
    ('CVE-2026-142748 NemesIIS aspx multidot traversal', '/x/.../winsxs/t.aspx', True),
    ('CVE-2026-142748 NemesIIS aspx multidot traversal', '/x/.../t.html', False),
    ('CVE-2026-142748 NemesIIS aspx multidot traversal', '/x/....aspx', False),   # 四点不含 /.../
    # NemesIIS r2: cookieless token + ... (S 形态为合法 cookieless 会话, 不拦防误伤)
    ('CVE-2026-142748 NemesIIS cookieless token', '/(X(123))/...?/p.aspx', True),
    ('CVE-2026-142748 NemesIIS cookieless token', '/(x(1))/p.aspx', False),
    ('CVE-2026-142748 NemesIIS cookieless token', '/(S(123))/...?/p.aspx', False),
    # NemesIIS r3: 引号/行分隔符的编码分层 (字面 / 双编码残留 / IIS %uXXXX 残留)
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx"', True),
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%22', True),     # %2522 双编码残留
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%u0022', True),  # IIS %u 编码残留
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx\n', True),
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%0a', True),     # %250a 双编码残留
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%u000a', True),
    ('CVE-2026-142748 NemesIIS encoded breakout', "/page.aspx'", True),
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%27', True),
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%u0027', True),
    ('CVE-2026-142748 NemesIIS encoded breakout', '/page.aspx%u0041', False),  # %u0041='A' 非触发字符
    ('CVE-2026-142748 NemesIIS encoded breakout', '/normal.aspx', False),
    ('CVE-2026-142748 NemesIIS encoded breakout', '/img/a.png"', False),       # 非 aspx: AND 不命中
    # CVE-2026-89283: 含 body 条件, 超出纯 uri 测试范围
    ('CVE-2026-89283 wppbm bulk password rewrite', '/wp-admin/admin-post.php', None),
]


def test_crmeb_146604(rules):
    """CVE-2026-146604 CRMEB 规则含 args 条件, 单独模拟 (args = 查询串)。"""
    conds = rules['CVE-2026-146604 CRMEB store_list sqli']
    reval = [c['value'] for c in conds[1:] if c.get('cond') == 'args'][0]
    p = re.compile(reval)
    cases = [
        ('latitude=1)+updatexml(1,concat(0x7e,md5(1)),1)+(1', True),
        ('latitude=1)+extractvalue(1,concat(0x7e,user()))+(1', True),
        ('latitude=31.23&longitude=121.47', False),
        ('latitude=1)+(1', False),
    ]
    bad = [(q[:40], w, bool(p.search(q))) for q, w in cases if bool(p.search(q)) != w]
    print('%-4s CRMEB 146604 args 语义 (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    return 0 if not bad else 1


def test_roundcube_16651(rules):
    """CVE-2017-16651 Roundcube 规则收紧锚定回归: 仅拦真实 exploit, 不误伤普通后台 POST。"""
    conds = rules['CVE-2017-16651 Roundcube timezone LFI'][1:]
    cases = [
        # method, args, body, expect_block
        ('POST', '_task=login',
         '_token=t&_task=login&_action=login&_timezone%5Bfiles%5D%5B1%5D%5Bpath%5D=%2Fetc%2Fpasswd&_url=&_user=a&_pass=b', True),
        ('POST', '_task=login', '_timezone[files][1][path]=/etc/passwd', True),
        ('POST', '', 'content=/etc/passwd', False),                     # 普通后台 POST 不应被全局 body 指纹误拦
        ('POST', '_task=login', 'message=/proc/self/environ', False),   # 无 _timezone 参数
        ('POST', '_task=login', '_timezone%5Bfiles%5D=x', False),       # 无敏感路径
        ('GET', '_task=login', '_timezone[files][1][path]=/etc/passwd', False),
    ]
    bad = []
    for method, args, body, expect in cases:
        hit = True
        for c in conds:
            op = c.get('op', 're')
            v = c['value']
            f = c['cond']
            if f == 'method':
                ok = (method == v) if op == 'eq' else (v.lower() in method.lower())
            elif f == 'args':
                ok = (v.lower() in args.lower()) if op == 'contains' else bool(re.search(v, args, re.I))
            elif f == 'body':
                if op == 'contains':
                    ok = v.lower() in body.lower()
                else:
                    ok = bool(re.search(v, body, re.I))
            else:
                ok = False
            if not ok:
                hit = False
                break
        if hit != expect:
            bad.append((method, args[:30], body[:40], expect, hit))
    print('%-4s Roundcube 16651 收紧锚定 (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    return 0 if not bad else 1


def test_geoserver_120705(rules):
    """CVE-2026-120705 GeoServer XXE 回归: 拦截 CreateStoredQuery 注入入口, 放行合法 WFS 流量。"""
    conds = rules['CVE-2026-120705 GeoServer WFS stored-query XXE'][1:]
    attack_body = ('<wfs:CreateStoredQuery xmlns:wfs="http://www.opengis.net/wfs/2.0" service="x/WFS" version="2.0.0">'
                   '<wfs:StoredQueryDefinition id="123"><wfs:QueryExpressionText returnFeatureTypes="" '
                   'language="urn:ogc:def:queryLanguage:OGC-WFS::WFS_QueryExpression" isPrivate="false">'
                   '<wfs:Query typeNames="">&lt;xi:include xmlns:xi="http://www.w3.org/2001/XInclude" xmlns="" '
                   'href="file:///etc/passwd" parse="text"/&gt;</wfs:Query></wfs:QueryExpressionText>'
                   '</wfs:StoredQueryDefinition></wfs:CreateStoredQuery>')
    cases = [
        # method, uri, body, expect_block
        ('POST', '/geoserver/wfs', attack_body, True),
        ('POST', '/geoserver/wfs', attack_body.replace('/etc/passwd', '/etc/shadow'), True),
        ('POST', '/geoserver/wfs', 'href="file://%2fetc%2fpasswd" parse="text"', True),
        ('POST', '/geoserver/wfs', '<wfs:GetFeature xmlns:wfs="http://www.opengis.net/wfs/2.0" version="2.0.0"/>', False),
        ('POST', '/geoserver/wfs', 'service=WFS&version=2.0.0&request=GetFeature', False),
        ('GET', '/geoserver/wfs?service=WFS&version=2.0.0&request=DescribeStoredQueries', None, False),
        ('POST', '/other/endpoint', attack_body, False),  # 端点未锚定不拦
    ]
    bad = []
    for method, uri, body, expect in cases:
        hit = True
        for c in conds:
            f, op, v = c['cond'], c.get('op', 're'), c['value']
            if f == 'method':
                ok = method == v
            elif f == 'uri':
                ok = v.lower() in uri.lower() if op == 'contains' else bool(re.search(v, uri, re.I))
            elif f == 'body':
                ok = v.lower() in body.lower() if op == 'contains' else bool(re.search(v, body, re.I))
            else:
                ok = False
            if not ok:
                hit = False
                break
        if hit != expect:
            bad.append((method, uri[:40], (body or '')[:40], expect, hit))
    print('%-4s GeoServer 120705 XXE (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    return 0 if not bad else 1


def test_llm_20261222(rules):
    """2026-12-22 LLM 旁路入库规则回归 (4 条: tree_path/.git., DrayTek cmdi, php-tag split, 括号 IPv6 SSRF)。"""
    cases = [
        ('CVE-2022-1884 upload tree_path git write', [
         ('POST', '/api/v1/repos/u/r/uploads?tree_path=.git.', None, True),
         ('POST', '/api/v1/repos/u/r/uploads?tree_path=%2egit%2e', None, True),
         ('POST', '/api/v1/repos/u/r/uploads?tree_path=docs', None, False),
         ('POST', '/api/v1/repos/u/r/uploads?tree_path=.gitignore', None, False),
         ('POST', '/api/v1/repos/u/r/uploads', 'tree_path=.git.', True),
         ('POST', '/upload', '------X\r\nContent-Disposition: form-data; name="tree_path"\r\n\r\n.git.\r\n------X--', True),
         ('POST', '/upload', '------X\r\nContent-Disposition: form-data; name="tree_path"\r\n\r\ndocs\r\n------X--', False)]),
        ('CVE-2026-155968 DrayTek delete_wlan_profile cmdi', [
         ('POST', '/mainfunction.cgi', 'profile_number=1%3Bid&previous_number=0', True),
         ('POST', '/mainfunction.cgi', 'profile_number=1;id&previous_number=0', True),
         ('POST', '/mainfunction.cgi', 'profile_number=1|id&previous_number=0', True),
         ('GET', '/mainfunction.cgi?profile_number=2%7Cls', None, True),
         ('POST', '/mainfunction.cgi', 'profile_number=1&previous_number=0', False),
         ('GET', '/mainfunction.cgi?profile_number=2', None, False),
         ('GET', '/mainfunction.cgi?other=1;id', None, False)]),
        ('CVE-2026-156008 website PAGE_CONTENT php-tag split', [
         ('POST', '/website/index.php?action=updatecontent',
          'PAGE_CONTENT=%3C%3F%3Chead%3E%3C%2Fhead%3Ephp%20system%28%27id%27%29%3B%3F%3E', True),
         ('POST', '/website/index.php?action=updatecontent', 'PAGE_CONTENT=%3Cp%3EHello%3C%2Fp%3E', False),
         ('POST', '/website/index.php?action=updatecontent', 'PAGE_CONTENT=%3C%3Fphp%20echo%201%3B%3F%3E', False)]),
        ('CVE-2026-156112 bracketed IPv6 SSRF payload', [
         ('GET', '/api?url=http%3A%2F%2F%5B%3A%3Affff%3A169.254.169.254%5D%2Flatest%2Fmeta-data%2F', None, True),
         ('GET', '/api?url=http://[::1]/health', None, True),
         ('POST', '/api', 'target=http://[::ffff:127.0.0.1]:8080/', True),
         ('GET', '/api?url=https%3A%2F%2Fexample.com%2Fresource', None, False),
         ('GET', '/api?host=2001%3Adb8%3A%3A1', None, False)]),
    ]
    failed = 0
    total = 0
    for rid, rcases in cases:
        conds = rules[rid]

        def ev(node, method, uri, args, body):
            if isinstance(node, list):
                op, subs = node[0], node[1:]
                rs = [ev(c, method, uri, args, body) for c in subs]
                return all(rs) if op == 'AND' else any(rs)
            f, op, v = node['cond'], node.get('op', 're'), node['value']
            if f == 'method':
                return method == v
            if f == 'uri':
                return v.lower() in uri.lower() if op == 'contains' else bool(re.search(v, uri, re.I))
            if f == 'args':
                return bool(re.search(v, args, re.I))
            if f == 'body':
                return bool(re.search(v, body, re.I))
            return False

        bad = []
        for method, uri, body, expect in rcases:
            total += 1
            args = uri.split('?', 1)[1] if '?' in uri else ''
            path = uri.split('?', 1)[0]
            hit = ev(conds, method, path, args, body or '')
            if hit != expect:
                bad.append((method, uri[:44], (body or '')[:44], expect, hit))
                failed += 1
        print('%-4s %s (%d 例)' % ('PASS' if not bad else 'FAIL', rid.split(' ')[1], len(rcases)))
        for b in bad:
            print('     bad:', b)
    return 1 if failed else 0


def ev_expr(conds, method, path, args, body):
    """引擎视角求值 combo 表达式 (method/uri/args/body 条件与 AND/OR/NOT/AT_LEAST)。"""
    if isinstance(conds, list):
        op, subs = conds[0], conds[1:]
        rs = [ev_expr(c, method, path, args, body) for c in subs]
        if any(r is None for r in rs):
            return None
        if op == 'AND':
            return all(rs)
        if op == 'OR':
            return any(rs)
        if op == 'NOT':
            return not rs[0]
        if op == 'AT_LEAST':
            return sum(1 for r in rs if r) >= int(subs[0])
        raise ValueError('unsupported op: %s' % op)
    if isinstance(conds, str):
        return None  # L1 检测器叶子不在纯条件测试范围
    f, op, v = conds['cond'], conds.get('op', 're'), conds['value']
    if f == 'method':
        return method == v
    if f == 'uri':
        return v.lower() in path.lower() if op == 'contains' else bool(re.search(v, path, re.I))
    if f == 'args':
        return bool(re.search(v, args, re.I))
    if f == 'body':
        return bool(re.search(v, body, re.I))
    return None


def test_llm_20261223(rules):
    """2026-12-23 LLM 旁路入库规则回归 (7 条, 含 2 条人工修复验证)。"""
    cases = [
        ('CVE-2026-156255 container.cgi install traversal', [
         ('GET', '/cgi-bin/container.cgi?CMD=install&c_name=../../etc', None, True),
         ('GET', '/cgi-bin/container.cgi?CMD=install&c_name=%2e%2e%2fetc', None, True),
         ('GET', '/cgi-bin/container.cgi?CMD=install&c_name=tpl1', None, False),
         ('GET', '/cgi-bin/container.cgi?CMD=remove&c_name=../../', None, False)]),
        ('CVE-2026-148703 importFilters columnName sqli', [
         ('POST', '/importFiltersFilterAction.action',
          '{"filterBodyPartSubConditions":[{"columnName":"(SELECT 1)"}]}', True),
         ('POST', '/importFiltersFilterAction.action',
          '{"filterBodyPartSubConditions":[{"columnName":"name"}]}', False),
         ('POST', '/importFiltersFilterAction.action', '{"other":"x--y"}', False)]),
        ('CVE-2026-155820 guru profile photo upload', [
         ('POST', '/guru/profile/update',
          '------X\r\nContent-Disposition: form-data; name="photo"; filename="shell.php"\r\n\r\n<?php?>\r\n------X--', True),
         ('POST', '/guru/profile/update',
          '------X\r\nContent-Disposition: form-data; name="photo"; filename="me.jpg"\r\n\r\nDATA\r\n------X--', False),
         ('POST', '/guru/profile/update', 'name=abc&age=1', False)]),
        ('CVE-2026-77209 orderColumn orderBy sqli', [
         ('GET', '/flowable-rest/service/management/tables/ACT_RU_TASK/data?orderAscendingColumn=NAME%2C(SELECT%201)%20--&orderDescendingColumn=ID', None, True),
         ('GET', '/x/data?orderAscendingColumn=(SELECT 1) --', None, True),
         ('GET', '/x/data?orderAscendingColumn=NAME&orderDescendingColumn=ID', None, False),
         ('GET', '/x/data?foo=select&orderAscendingColumn=NAME', None, False)]),
        ('CVE-2026-157867 daq sids json length', [
         ('GET', '/api/daq?sids=%7B%22a%22%3A%7B%22length%22%3A5%7D%7D', None, True),
         ('GET', '/api/daq?sids={"a":{"length":5}}', None, True),
         ('GET', '/api/daq?sids={"a":{"name":"x"}}', None, False)]),
        ('CVE-2026-157911 private files traversal', [
         ('GET', '/private/files/%2e%2e/x', None, True),
         ('GET', '/private/files/../../etc', None, True),
         ('GET', '/private/files/list', None, False),
         ('GET', '/public/../x', None, False)]),
        ('CVE-2026-156585 cstecgi getCrpcConfig', [
         ('POST', '/cgi-bin/cstecgi.cgi', 'getCrpcConfig', True),
         ('GET', '/cgi-bin/cstecgi.cgi?cmd=getCrpcCfg', None, True),
         ('POST', '/cgi-bin/cstecgi.cgi', 'getLogin', False),
         ('POST', '/other.cgi', 'getCrpcConfig', False)]),
    ]
    failed = total = 0
    for rid, rcases in cases:
        bad = []
        for method, uri, body, expect in rcases:
            total += 1
            args = uri.split('?', 1)[1] if '?' in uri else ''
            path = uri.split('?', 1)[0]
            hit = ev_expr(rules[rid], method, path, args, body or '')
            if hit != expect:
                bad.append((method, uri[:44], (body or '')[:44], expect, hit))
                failed += 1
        print('%-4s %s (%d 例)' % ('PASS' if not bad else 'FAIL', rid.split(' ')[1], len(rcases)))
        for b in bad:
            print('     bad:', b)
    return 1 if failed else 0


def test_brevo_14436(rules):
    """CVE-2025-14436 Brevo 回调存储型 XSS 回归 (人工收紧草稿: 端点+参数值内锚定, 覆盖 body/query 双载体)。"""
    cases = [
        ('POST', '/index.php?pagename=sendinblue-callback',
         'user_connection_id=%3Cimg%20src%3Dx%20onerror%3Dalert(document.domain)%3E', True),
        ('POST', '/index.php?pagename=sendinblue-callback',
         'user_connection_id=<img src=x onerror=alert(document.domain)>', True),
        ('POST', '/index.php?pagename=sendinblue-callback',
         'a=1&user_connection_id=%3Csvg%2Fonload%3Dalert(1)%3E', True),
        ('POST', '/index.php?pagename=sendinblue-callback',
         'user_connection_id=%3Cscript%3Ealert(1)%3C%2Fscript%3E&x=2', True),
        ('GET', '/index.php?pagename=sendinblue-callback&user_connection_id=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E',
         None, True),
        # 放行: 正常回调 / 无事件指纹 HTML / 非回调端点 / 草稿误拦场景 / 参数名不同
        ('POST', '/index.php?pagename=sendinblue-callback', 'user_connection_id=abc123token456', False),
        ('POST', '/index.php?pagename=sendinblue-callback', 'user_connection_id=%3Cp%3Ehello%3C%2Fp%3E', False),
        ('POST', '/index.php?pagename=other', 'user_connection_id=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E', False),
        ('POST', '/wp-admin/post.php', 'content=%3Cp%20onclick%3Dalert(1)%3Ex%3C%2Fp%3E', False),
        ('POST', '/index.php?pagename=sendinblue-callback', 'connection_id=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E', False),
    ]
    failed = total = 0
    bad = []
    for method, uri, body, expect in cases:
        total += 1
        args = uri.split('?', 1)[1] if '?' in uri else ''
        path = uri.split('?', 1)[0]
        hit = ev_expr(rules['CVE-2025-14436 Brevo callback stored XSS'], method, path, args, body or '')
        if hit != expect:
            bad.append((method, uri[:44], (body or '')[:44], expect, hit))
            failed += 1
    print('%-4s Brevo 14436 stored XSS (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    for b in bad:
        print('     bad:', b)
    return 1 if failed else 0


def test_llm_20261224(rules):
    """2026-12-24 LLM 旁路入库规则回归 (5 条, 含 3 条人工修复验证 + 1 条 header 条件规则)。"""
    cases = [
        ('CVE-2026-158897 tick-stock code save RCE', [
         ('POST', '/api/strategies/code/save', '{"name":"s","code":"x=1","strict":false}', True),
         ('POST', '/api/strategies/code/save', '{"code":"c=\"\".__class__.__mro__[1].__subclasses__()"}', True),
         ('POST', '/api/strategies/code/save', '{"code":"mods=().__class__.__bases__[0].__subclasses__()"}', True),
         ('POST', '/api/strategies/code/save', '{"code":"__builtins__"}', True),
         ('POST', '/api/strategies/code/save', '{"code":"import os"}', False),
         ('POST', '/api/strategies/code/save', '{"code":"d=self.__dict__"}', False),
         ('POST', '/api/strategies/code/save', '{"strict":true,"code":"x"}', False),
         ('POST', '/api/other/save', '{"code":"__builtins__"}', False)]),
        ('CVE-2026-158825 tanstack devtools install RCE', [
         ('POST', '/__devtools/send', '{"event":"install-devtools","package":"evil"}', True),
         ('POST', '/__devtools/send', '{"event":"install%2ddevtools"}', True),
         ('POST', '/__devtools/send', '{"event":"select-devtools"}', False),
         ('POST', '/__devtools/other', '{"event":"install-devtools"}', False)]),
        ('CVE-2025-71506 hedgefund save-json traversal', [
         ('POST', '/storage/save-json', '{"filename":"../../etc/x.json","data":{}}', True),
         ('POST', '/storage/save-json', '{"filename":"..\\x.json"}', True),
         ('POST', '/storage/save-json', '{"filename":"%2e%2e%2fx.json"}', True),
         ('POST', '/storage/save-json', '{"filename":"/etc/x.json"}', True),
         ('POST', '/storage/save-json', '{"filename":"sub/dir/x.json"}', False),
         ('POST', '/storage/save-json', '{"filename":"report.json"}', False),
         ('POST', '/storage/save-other', '{"filename":"../../x"}', False)]),
        ('CVE-2026-158949 serve_spa traversal secrets', [
         ('GET', '/static/../.env', None, True),
         ('GET', '/%2e%2e/.env', None, True),
         ('GET', '/static%2f..%2f.session_secret', None, True),
         ('GET', '/x/..%2f.env', None, True),
         ('GET', '/static/../app.py', None, False),
         ('GET', '/docs/readme.env2', None, False),
         ('GET', '/x/....env', None, False)]),
    ]
    failed = total = 0
    for rid, rcases in cases:
        bad = []
        for method, uri, body, expect in rcases:
            total += 1
            args = uri.split('?', 1)[1] if '?' in uri else ''
            path = uri.split('?', 1)[0]
            hit = ev_expr(rules[rid], method, path, args, body or '')
            if hit != expect:
                bad.append((method, uri[:44], (body or '')[:44], expect, hit))
                failed += 1
        print('%-4s %s (%d 例)' % ('PASS' if not bad else 'FAIL', rid.split(' ')[1], len(rcases)))
        for b in bad:
            print('     bad:', b)

    # CVE-2026-155829 header 条件规则单独模拟 (ev_expr 不支持 header)
    conds = rules['CVE-2026-155829 homelab ws lifetime dos']
    hdr_cases = [
        ('GET', '/ws/lifetime', {'Upgrade': 'websocket'}, True),
        ('GET', '/ws/lifetime', {'Upgrade': 'WebSocket'}, True),
        ('GET', '/ws/lifetime', {}, False),
        ('GET', '/ws/other', {'Upgrade': 'websocket'}, False),
        ('POST', '/ws/lifetime', {'upgrade': 'WebSocket, other'}, True),
    ]
    for method, uri, hdrs, expect in hdr_cases:
        total += 1
        header_text = '\r\n'.join('%s: %s' % kv for kv in hdrs.items())
        hit = True
        for c in conds[1:]:
            f, op, v = c['cond'], c.get('op', 're'), c['value']
            if f == 'uri':
                ok = v.lower() in uri.lower() if op == 'contains' else (uri == v if op == 'eq' else bool(re.search(v, uri, re.I)))
            elif f == 'header':
                ok = bool(re.search(v, header_text, re.I))
            else:
                ok = False
            if not ok:
                hit = False
                break
        if hit != expect:
            print('     bad hdr:', (method, uri, hdrs, expect, hit))
            failed += 1
    print('%-4s homelab 155829 ws lifetime (%d 例)' % ('PASS' if failed == 0 else 'FAIL', len(hdr_cases)))
    return 1 if failed else 0


def _eval_full(conds, method, url, body, hdrs):
    """完整引擎视角求值 (uri 一次解码, args/body 原文, header 多行文本)。"""
    if isinstance(conds, list):
        op, subs = conds[0], conds[1:]
        rs = [_eval_full(c, method, url, body, hdrs) for c in subs]
        if op == 'AND':
            return all(rs)
        if op == 'OR':
            return any(rs)
        if op == 'NOT':
            return not rs[0]
        raise ValueError('unsupported op: %s' % op)
    f, op, v = conds['cond'], conds.get('op', 're'), conds['value']
    path, _, args = url.partition('?')
    uri = unquote(path)
    if f == 'method':
        subject = method
    elif f == 'uri':
        subject = uri
    elif f == 'args':
        subject = args
    elif f == 'body':
        subject = body or ''
    elif f == 'header':
        subject = '\r\n'.join('%s: %s' % kv for kv in (hdrs or {}).items())
    elif f == 'cookie':
        subject = (hdrs or {}).get('Cookie', '')
    elif f == 'content_type':
        subject = (hdrs or {}).get('Content-Type', '')
    else:
        raise ValueError('unsupported cond: %s' % f)
    if op == 'eq':
        return subject.lower() == v.lower()
    if op == 'contains':
        return v.lower() in subject.lower()
    if op == 'prefix':
        return subject.lower().startswith(v.lower())
    return bool(re.search(v, subject, re.I))


def test_llm_20261225(rules):
    """2026-12-25 人工复核入库规则回归 (9 条, 覆盖 uri/args/body/header 条件与解码语义)。"""
    # (rule_id, method, url, body, headers, expect)
    cases = [
        # CVE-2026-157897 SeaDoc slate __proto__ 原型污染
        ('CVE-2026-157897 sdoc slate __proto__ pollution', 'POST', '/api/v2.1/doc/abc',
         '{"operations":[{"type":"set_node","path":["__proto__","isAdmin"],"properties":{}}]}', {}, True),
        ('CVE-2026-157897 sdoc slate __proto__ pollution', 'POST', '/api/v2.1/doc/abc',
         '{"operations":[{"type":"insert_node","path":["constructor"]}]}&k=%5f%5fproto%5f%5f', {}, True),
        ('CVE-2026-157897 sdoc slate __proto__ pollution', 'POST', '/api/v2.1/doc/abc',
         '{"operations":[{"type":"set_node","path":["data","title"]}]}', {}, False),
        ('CVE-2026-157897 sdoc slate __proto__ pollution', 'POST', '/api/v2.1/doc/abc',
         '{"config":{"__proto__":{}}}', {}, False),
        # CVE-2026-159152 facileManager SSH 私钥泄漏
        ('CVE-2026-159152 facilemanager ssh key_priv leak', 'POST', '/admin-servers.php?ssh=key_priv',
         'module_name=fmDNS&module_type=CLIENT', {'AUTHKEY': 'default'}, True),
        ('CVE-2026-159152 facilemanager ssh key_priv leak', 'POST', '/admin-servers.php?ssh=key%5fpriv',
         'module_name=fmDNS', {'AuthKey': 'default'}, True),
        ('CVE-2026-159152 facilemanager ssh key_priv leak', 'POST', '/admin-servers.php?ssh=key_pub',
         'module_name=fmDNS', {'AUTHKEY': 'default'}, False),
        ('CVE-2026-159152 facilemanager ssh key_priv leak', 'POST', '/admin-servers.php?ssh=key_priv',
         'module_name=fmDNS', {'AUTHKEY': 'wrong'}, False),
        # CVE-2026-159153 Platypush /resources/ 路径穿越
        ('CVE-2026-159153 platypush resources traversal', 'GET', '/resources/photos/..%2f..%2fetc/passwd', '', {}, True),
        ('CVE-2026-159153 platypush resources traversal', 'GET', '/resources/photos/%2e%2e%2fconfig.yaml', '', {}, True),
        ('CVE-2026-159153 platypush resources traversal', 'GET', '/resources/photos/../../main.db', '', {}, True),
        ('CVE-2026-159153 platypush resources traversal', 'GET', '/resources/photos/vacation.jpg', '', {}, False),
        ('CVE-2026-159153 platypush resources traversal', 'GET', '/resources/photos/report..jpg', '', {}, False),
        ('CVE-2026-159153 platypush resources traversal', 'GET', '/static/../../etc/passwd', '', {}, False),
        # CVE-2026-159174 local-content-share 端点路径穿越
        ('CVE-2026-159174 local-content-share traversal', 'GET', '/raw/..%2f..%2fetc/passwd', '', {}, True),
        ('CVE-2026-159174 local-content-share traversal', 'POST', '/delete/%2e%2e%2fdata/x', '', {}, True),
        ('CVE-2026-159174 local-content-share traversal', 'GET', '/download/../../etc/shadow', '', {}, True),
        ('CVE-2026-159174 local-content-share traversal', 'GET', '/raw/report.txt', '', {}, False),
        ('CVE-2026-159174 local-content-share traversal', 'GET', '/static/../../etc/passwd', '', {}, False),
        # CVE-2026-159443 facileManager addserial 参数名 SQLi
        ('CVE-2026-159443 facilemanager addserial param-name sqli', 'POST', '/admin-servers.php?addserial',
         "module_name=fmDNS&update_from_client=1&server_status%3d%27active%27%2cserver_version%3d(SELECT/**/1)&server_os_distro=x",
         {'AUTHKEY': 'default'}, True),
        ('CVE-2026-159443 facilemanager addserial param-name sqli', 'POST', '/admin-servers.php?addserial',
         "server_status='active',server_installed='yes'=x", {'AUTHKEY': 'default'}, True),
        ('CVE-2026-159443 facilemanager addserial param-name sqli', 'POST', '/admin-servers.php?addserial',
         'module_name=fmDNS&server_name=ns1', {'AUTHKEY': 'default'}, False),
        ('CVE-2026-159443 facilemanager addserial param-name sqli', 'POST', '/admin-servers.php?genserial',
         "server_status='active'", {'AUTHKEY': 'default'}, False),
        # CVE-2026-159564 Argo CD helmCharts releaseName 参数注入
        ('CVE-2026-159564 argocd helm post-renderer inject', 'POST', '/application.ApplicationService/GetManifestsWithFiles',
         '{"helmCharts":[{"name":"test","releaseName":"--post-renderer=/bin/sh"}]}', {}, True),
        ('CVE-2026-159564 argocd helm post-renderer inject', 'POST', '/application.ApplicationService/GetManifestsWithFiles',
         'helmCharts\x12--post-renderer=/bin/sh', {}, True),
        ('CVE-2026-159564 argocd helm post-renderer inject', 'POST', '/application.ApplicationService/GetManifestsWithFiles',
         '{"helmCharts":[{"name":"test","releaseName":"my-release"}]}', {}, False),
        ('CVE-2026-159564 argocd helm post-renderer inject', 'POST', '/api/webhook',
         '{"cmd":"--post-renderer=/bin/sh"}', {}, False),
        # CVE-2026-159177 GoDoxy 分号路径参数鉴权绕过
        ('CVE-2026-159177 godoxy semicolon path bypass', 'GET', '/public/..;/admin', '', {}, True),
        ('CVE-2026-159177 godoxy semicolon path bypass', 'GET', '/public/..%3b/admin', '', {}, True),
        ('CVE-2026-159177 godoxy semicolon path bypass', 'GET', '/public/..%5cadmin', '', {}, True),
        ('CVE-2026-159177 godoxy semicolon path bypass', 'GET', '/public/index.html', '', {}, False),
        ('CVE-2026-159177 godoxy semicolon path bypass', 'GET', '/public/a/../b', '', {}, False),
        # CVE-2026-159571 Argo CD 伪造身份头
        ('CVE-2026-159571 argocd forged identity headers', 'GET', '/api/v1/applications',
         '', {'Argocd-User-Groups': 'admin'}, True),
        ('CVE-2026-159571 argocd forged identity headers', 'POST', '/application.ApplicationService/GetManifestsWithFiles',
         '', {'Argocd-Target-Cluster-URL': 'https://evil.example'}, True),
        ('CVE-2026-159571 argocd forged identity headers', 'GET', '/api/v1/applications',
         '', {'Authorization': 'Bearer token'}, False),
        ('CVE-2026-159571 argocd forged identity headers', 'GET', '/other/path',
         '', {'Argocd-User-Groups': 'admin'}, False),
        # CVE-2026-159169 Directus 通配符别名内存耗尽
        ('CVE-2026-159169 directus wildcard alias dos', 'GET', '/items/test?fields=*&alias[*]=x', '', {}, True),
        ('CVE-2026-159169 directus wildcard alias dos', 'POST', '/items/test',
         'fields=%2a&alias%5b%2a%5d=x', {}, True),
        ('CVE-2026-159169 directus wildcard alias dos', 'GET', '/items/test?fields=id,name&alias[x]=y', '', {}, False),
        ('CVE-2026-159169 directus wildcard alias dos', 'GET', '/items/test?fields=*', '', {}, False),
    ]
    failed = 0
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            print('     bad: %s %s %s %s expect=%s got=%s' % (rid, method, url[:60], body[:50], expect, got))
            failed += 1
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    return failed


def test_pr12_20261225(rules):
    """PR #12 (2026-12-25) 人工复核入库规则回归 (2 条, 含 NOT / cookie / header 条件)。"""
    cases = [
        # CVE-2026-159295 D-Link /cpe JSON-RPC 鉴权绕过
        ('CVE-2026-159295 dlink cpe jsonrpc auth bypass', 'POST', '/cpe',
         '{"jsonrpc":"2.0","id":1,"method":"Login","params":{"Login":"root"}}', {}, True),
        ('CVE-2026-159295 dlink cpe jsonrpc auth bypass', 'POST', '/cpe',
         '{"jsonrpc":"2.0","id":1,"method":"GetConfig"}', {}, True),
        ('CVE-2026-159295 dlink cpe jsonrpc auth bypass', 'POST', '/cpe',
         '{"jsonrpc":"2.0","id":1,"method":"GetParameterValues"}', {}, True),
        ('CVE-2026-159295 dlink cpe jsonrpc auth bypass', 'POST', '/cpe',
         '{"jsonrpc":"2.0","id":1,"method":"Login","params":{"Login":"root","Password":"wrong"}}', {}, False),
        ('CVE-2026-159295 dlink cpe jsonrpc auth bypass', 'POST', '/cpe',
         '{"jsonrpc":"2.0","id":1,"method":"GetConfig"}', {'Cookie': 'DMSD-Access-Token=abc'}, False),
        ('CVE-2026-159295 dlink cpe jsonrpc auth bypass', 'GET', '/other',
         '{"jsonrpc":"2.0","id":1,"method":"GetConfig"}', {}, False),
        # CVE-2026-159336 itsourcecode php_action 鉴权绕过
        ('CVE-2026-159336 stock management php_action auth bypass', 'GET', '/stock/php_action/fetchProductData.php',
         '', {}, True),
        ('CVE-2026-159336 stock management php_action auth bypass', 'POST', '/php_action/createOrder.php',
         'product=1', {}, True),
        ('CVE-2026-159336 stock management php_action auth bypass', 'GET', '/stock/php_action/fetchProductData.php',
         '', {'Cookie': 'PHPSESSID=abc123'}, False),
        ('CVE-2026-159336 stock management php_action auth bypass', 'GET', '/stock/index.php', '', {}, False),
    ]
    failed = 0
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            print('     bad: %s %s %s %s expect=%s got=%s' % (rid, method, url[:50], body[:40], expect, got))
            failed += 1
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    return failed


def test_pr13_20261225(rules):
    """PR #13 (2026-12-25) nuclei2combo 入库规则回归 (CVE-2026-119155 wpForo SQLi)。"""
    rid = 'CVE-2026-119155 wpforo admin-ajax sqli'
    cases = [
        ('POST', '/wp-admin/admin-ajax.php',
         "action=wpforo_get_member_template&_wpfnonce=123&href[slug]=community&href[locale]=x'+OR+(SELECT+1+FROM+(SELECT+SLEEP(0))a))+--+", True),
        ('POST', '/wp-admin/admin-ajax.php',
         'action=wpforo_get_member_template&href[locale]=x%27+OR+(SELECT+SLEEP%286%29)+--+', True),
        ('POST', '/wp-admin/admin-ajax.php',
         'action=wpforo_get_member_template&_wpfnonce=123&href[slug]=community&href[locale]=en', False),
        ('GET', '/wp-admin/admin-ajax.php?action=wpforo_get_member_template&href[locale]=SLEEP(0)', '', False),
        ('POST', '/wp-admin/admin.php', "sortby=1' AND SLEEP(5)-- -", False),
        ('POST', '/wp-admin/admin-ajax.php', 'message=asleep(2) later', False),
    ]
    bad = []
    for method, url, body, expect in cases:
        got = _eval_full(rules[rid], method, url, body, {})
        if got != expect:
            bad.append((method, url[:40], body[:50], expect, got))
    print('%-4s wpForo 119155 (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    return 0 if not bad else 1


def test_llm_20261226(rules):
    """2026-12-26 人工复核入库规则回归 (CVE-2026-159702 TastyIgniter 批量赋值提权)。"""
    rid = 'CVE-2026-159702 tastyigniter account mass assignment'
    cases = [
        ('POST', '/admin/users/account', 'onSave=1&super_user=1&email=test@example.com', {}, True),
        ('POST', '/admin/users/account', '{"super_user":1,"email":"a@b.c"}', {}, True),
        ('POST', '/admin/users/account', '{"super_user": true}', {}, True),
        ('POST', '/admin/users/account', 'onSave=1&super_user=0&email=test@example.com', {}, False),
        ('POST', '/admin/users/account', 'onSave=1&super_user=10', {}, False),
        ('POST', '/admin/users/account', 'onSave=1&not_super_user=1', {}, False),
        ('GET', '/admin/users/account?super_user=1', '', {}, False),
        ('POST', '/admin/other', 'super_user=1', {}, False),
    ]
    bad = []
    for method, url, body, hdrs, expect in cases:
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((method, url[:40], body[:50], expect, got))
    print('%-4s tastyigniter 159702 (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    return 0 if not bad else 1


def test_pr14_20261226(rules):
    """PR #14 (2026-12-26) 人工收紧规则回归 (CVE-2026-127006 Nexi XPay 反射 XSS)。"""
    rid = 'CVE-2026-127006 nexi xpay googlepay xss'
    p = '/?rest_route=/woocommerce-gateway-nexi-xpay/googlepay/panonly/1'
    cases = [
        ('GET', p + '&id=1</script><img%20src=x%20onerror=alert(document.domain)>', '', {}, True),
        ('GET', p + '&id=1%3Cscript%3E', '', {}, True),
        ('GET', p + '&id=1%27%3Balert(1)//', '', {}, True),
        ('GET', '/?rest_route=%2Fwoocommerce-gateway-nexi-xpay%2Fgooglepay%2Fpanonly%2F1&id=1%3Cscript%3E', '', {}, True),
        ('GET', '/wp-json/woocommerce-gateway-nexi-xpay/googlepay/panonly/1?id=1</script>', '', {}, True),
        ('GET', p + '&id=1', '', {}, False),
        ('GET', '/wp-json/woocommerce-gateway-nexi-xpay/googlepay/panonly/1?id=123', '', {}, False),
        ('GET', '/?rest_route=/other&id=1</script>', '', {}, False),
        ('GET', p + '&id=1&onerror=alert(1)', '', {}, False),
    ]
    bad = []
    for method, url, body, hdrs, expect in cases:
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((method, url[:60], expect, got))
    print('%-4s nexi xpay 127006 (%d 例)' % ('PASS' if not bad else 'FAIL', len(cases)))
    return 0 if not bad else 1


def test_llm_20261227(rules):
    """2026-12-27 人工复核入库规则回归 (5 条: authentik/cloudcmd/rustguac/dozzle/dash)。"""
    cases = [
        # CVE-2026-160086 authentik outpost 路径穿越
        ('CVE-2026-160086 authentik outpost traversal', 'GET', '/outpost.goauthentik.io/../api/v1/secret', '', {}, True),
        ('CVE-2026-160086 authentik outpost traversal', 'GET', '/outpost.goauthentik.io/%2e%2e/api/v1/secret', '', {}, True),
        ('CVE-2026-160086 authentik outpost traversal', 'GET', '/outpost.goauthentik.io/%252e%252e/api', '', {}, True),
        ('CVE-2026-160086 authentik outpost traversal', 'GET', '/outpost.goauthentik.io/api/v1/secret', '', {}, False),
        ('CVE-2026-160086 authentik outpost traversal', 'GET', '/other/../api', '', {}, False),
        # CVE-2026-160117 cloudcmd move/copy 路径穿越
        ('CVE-2026-160117 cloudcmd move copy traversal', 'PUT', '/api/v1/move', '{"names":["../etc/passwd"]}', {}, True),
        ('CVE-2026-160117 cloudcmd move copy traversal', 'PUT', '/api/v1/copy', '{"names":["..\\\\secret"]}', {}, True),
        ('CVE-2026-160117 cloudcmd move copy traversal', 'PUT', '/api/v1/move', '{"names":["%2e%2e%2fetc"]}', {}, True),
        ('CVE-2026-160117 cloudcmd move copy traversal', 'PUT', '/api/v1/move', '{"names":["docs/file.txt"]}', {}, False),
        ('CVE-2026-160117 cloudcmd move copy traversal', 'POST', '/api/v1/move', '{"names":["../x"]}', {}, False),
        # CVE-2026-160239 rustguac token cap bypass
        ('CVE-2026-160239 rustguac token cap bypass', 'POST', '/api/me/tokens', '{"label":"ci"}',
         {'Content-Type': 'application/json', 'Authorization': 'Bearer tok_limited'}, True),
        ('CVE-2026-160239 rustguac token cap bypass', 'POST', '/api/me/tokens',
         '{"label":"ci","max_role":"poweruser"}',
         {'Content-Type': 'application/json', 'Authorization': 'Bearer tok_limited'}, False),
        ('CVE-2026-160239 rustguac token cap bypass', 'POST', '/api/me/tokens',
         '{"label":"ci","expires_at":"2027-01-01"}',
         {'Content-Type': 'application/json', 'Authorization': 'Bearer tok_limited'}, False),
        ('CVE-2026-160239 rustguac token cap bypass', 'POST', '/api/me/tokens', '{"label":"ci"}',
         {'Content-Type': 'application/json', 'Cookie': 'session=abc'}, False),
        ('CVE-2026-160239 rustguac token cap bypass', 'POST', '/api/me/tokens', '{"label":"ci"}',
         {'Content-Type': 'text/plain', 'Authorization': 'Bearer tok_limited'}, False),
        # CVE-2026-160333 dozzle notifications CSRF
        ('CVE-2026-160333 dozzle notifications csrf', 'POST', '/api/notifications/test', '{}',
         {'Content-Type': 'text/plain'}, True),
        ('CVE-2026-160333 dozzle notifications csrf', 'POST', '/api/notifications/test', '{}',
         {'Content-Type': 'application/json'}, False),
        ('CVE-2026-160333 dozzle notifications csrf', 'GET', '/api/notifications/test', '',
         {'Content-Type': 'text/plain'}, False),
        # CVE-2026-160220 Dash 过滤器代码注入
        ('CVE-2026-160220 dash update component code injection', 'POST', '/_dash-update-component',
         '{"inputs":[{"value":"__import__(\'os\').system(\'id\')"}]}', {}, True),
        ('CVE-2026-160220 dash update component code injection', 'POST', '/_dash-update-component',
         '{"inputs":[{"value":"eval(1+1)"}]}', {}, True),
        ('CVE-2026-160220 dash update component code injection', 'POST', '/_dash-update-component',
         '{"inputs":[{"value":"sales > 100"}]}', {}, False),
        ('CVE-2026-160220 dash update component code injection', 'GET', '/_dash-update-component', '', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:50], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    return len(bad)


def test_pr15_20261228(rules):
    """PR #15 (2026-12-28) 人工复核入库规则回归 (Easypanel 两例: ws/serviceLogs 命令注入 + upload-code 路径穿越)。"""
    cases = [
        # CVE-2026-160309 /ws/serviceLogs composeInternalService 命令注入
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=foo;id', '', {}, True),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=foo%3bid', '', {}, True),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=foo|id', '', {}, True),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=foo$(id)', '', {}, True),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=foo%24%28id%29', '', {}, True),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=web', '', {}, False),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/serviceLogs?composeInternalService=web&other=x;id', '', {}, False),
        ('CVE-2026-160309 easypanel servicelogs cmdi', 'GET', '/ws/other?composeInternalService=foo;id', '', {}, False),
        # CVE-2026-160310 /api/upload-code serviceName 路径穿越 (args/body 双载体)
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code?serviceName=../../etc/passwd', '', {}, True),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code?serviceName=%2e%2e%2fetc%2fpasswd', '', {}, True),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code?serviceName=my-service', '', {}, False),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code', '{"serviceName":"../../x"}', {}, True),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code', '{"serviceName":"..\\\\x"}', {}, True),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code', '{"serviceName":"..%2fx"}', {}, True),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/upload-code', '{"serviceName":"app"}', {}, False),
        ('CVE-2026-160310 easypanel upload-code traversal', 'GET', '/api/upload-code?serviceName=../../x', '', {}, True),
        ('CVE-2026-160310 easypanel upload-code traversal', 'POST', '/api/other?serviceName=../../x', '', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:50], body[:40], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def test_llm_20261228(rules):
    """2026-12-28 bypass 队列首轮入库规则回归 (4 条: omxremote/conquest/cansnippet/oshmi; 160560 iot-master REJECT 未入库)。"""
    cases = [
        # CVE-2026-160556 omxremote POST /remove file 参数穿越 (人工收紧: 补 file 锚点)
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/remove', 'file=../../etc/passwd', {}, True),
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/remove', '{"file":"../../x"}', {}, True),
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/remove', 'file=%2e%2e%2fmedia', {}, True),
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/remove', 'file=media/song.mp3', {}, False),
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/remove', '{"filename":"../../x"}', {}, False),
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/remove', 'id=3', {}, False),
        ('CVE-2026-160556 omxremote remove file traversal', 'POST', '/other', 'file=../../x', {}, False),
        # CVE-2026-160550 Conquest Ladle 双路由穿越
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/luiz/../../dicom.ini', '', {}, True),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/luiz/viewer.js', '', {}, False),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/ohiftop/third_party/%2e%2e%2fdicom.ini', '', {}, True),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/ohiftop/third_party/x/%2e%2e/dicom.ini', '', {}, True),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/luiz/%252e%252e%252fdicom.ini', '', {}, True),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/ohiftop/third_party/%252e%252e%252fdicom.ini', '', {}, True),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/other/../../x', '', {}, False),
        ('CVE-2026-160550 conquest ladle app traversal', 'GET', '/app/luiz2/../../x', '', {}, False),
        # CVE-2026-160552 canSnippet tags.php tag 参数引号注入
        ('CVE-2026-160552 cansnippet tags sqli', 'GET', '/tags.php?tag=%27', '', {}, True),
        ('CVE-2026-160552 cansnippet tags sqli', 'GET', '/tags.php?tag=php%27+OR+1%3D1', '', {}, True),
        ('CVE-2026-160552 cansnippet tags sqli', 'GET', '/tags.php?tag=php', '', {}, False),
        ('CVE-2026-160552 cansnippet tags sqli', 'GET', '/tags.php?subtag=%27', '', {}, False),
        ('CVE-2026-160552 cansnippet tags sqli', 'GET', '/index.php?tag=%27', '', {}, False),
        # CVE-2026-160558 OSHMI proxy.php file:// 多层编码 LFI
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/proxy.php?file=file:///etc/passwd', '', {}, True),
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/proxy.php?file=file%3a%2f%2f%2fetc%2fpasswd', '', {}, True),
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/proxy.php?file=file%253a%252f%252fetc%252fpasswd', '', {}, True),
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/proxy.php?file=file%25253a%25252f%25252fetc%25252fpasswd', '', {}, True),
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/proxy.php?url=http://evil/x', '', {}, False),
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/proxy.php?file=http://evil/x', '', {}, False),
        ('CVE-2026-160558 oshmi proxy file lfi', 'GET', '/other.php?file=file:///etc/passwd', '', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:50], body[:40], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def test_pr16_20261229(rules):
    """2026-12-29 PR#16 LLM 旁路入库 (2 条: HaloPSA Slack 导入绕过 / TranslateBooksWithLLMs 穿越)。"""
    cases = [
        # CVE-2026-160777 HaloPSA /api/Tickets _isimport & _importtype=slack 鉴权绕过
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?_isimport=slack&_importtype=slack', '', {}, True),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'GET', '/api/tickets?_importtype=slack&_isimport=slack', '', {}, True),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?_isimport%3Dslack&_importtype%3Dslack', '', {}, True),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?x=1&_isimport=slack&_importtype=slack', '', {}, True),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?_isimport=slack', '', {}, False),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?_importtype=slack', '', {}, False),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?_isimport=normal&_importtype=slack', '', {}, False),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets?x_isimport=slack&_importtype=slack', '', {}, False),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Tickets', '', {}, False),
        ('CVE-2026-160777 halopsa tickets slack import bypass', 'POST', '/api/Other?_isimport=slack&_importtype=slack', '', {}, False),
        # CVE-2026-160960 TranslateBooksWithLLMs DELETE translation_id 路径穿越
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'DELETE', '/api/translations/..%2f..%2fetc%2fpasswd/checkpoint', '', {}, True),
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'DELETE', '/api/translations/%2e%2e%2fsecret/checkpoint', '', {}, True),
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'DELETE', '/api/translations/%252e%252e%252fsecret/checkpoint', '', {}, True),
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'DELETE', '/api/translations/abc/../../etc/checkpoint', '', {}, False),
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'DELETE', '/api/translations/abc123def456/checkpoint', '', {}, False),
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'GET', '/api/translations/../../etc/checkpoint', '', {}, False),
        ('CVE-2026-160960 translatebookswithllms translation_id traversal', 'DELETE', '/api/other/../../etc/checkpoint', '', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:60], body[:40], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def test_pr17_20261229(rules):
    """2026-12-29 PR#17 人工复核入库 (4 条: NPMplus 穿越 / PHPNuxBill 盲注 / OpenCloud 鉴权绕过 / GLPI 穿越删除)。"""
    cases = [
        # CVE-2026-102738 NPMplus /images/ 前缀 + 穿越序列
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/images/gravatar../env.sha512sum', '', {}, True),
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/images/gravatar..%2fenv.sha512sum', '', {}, True),
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/images/%252e%252e%252fenv.sha512sum', '', {}, True),
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/images/gravatar.png', '', {}, False),
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/images/', '', {}, False),
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/other/images/../env.sha512sum', '', {}, False),
        ('CVE-2026-102738 npmplus images traversal', 'GET', '/imagesx/../env.sha512sum', '', {}, False),
        # CVE-2026-108107 PHPNuxBill POST /radius.php + body SLEEP(数字)
        ('CVE-2026-108107 phpnuxbill radius sqli', 'POST', '/radius.php?action=authenticate',
         "password=123&username=x'+OR+(SELECT+1+FROM+(SELECT+SLEEP(3))a)--+-", {}, True),
        ('CVE-2026-108107 phpnuxbill radius sqli', 'POST', '/radius.php',
         "username=x'+OR+(SELECT+1+FROM+(SELECT+SLEEP%287%29)a)--+-", {}, True),
        ('CVE-2026-108107 phpnuxbill radius sqli', 'POST', '/app/radius.php', 'x=SLEEP (5)', {}, True),
        ('CVE-2026-108107 phpnuxbill radius sqli', 'POST', '/radius.php?action=authenticate',
         'username=admin&password=secret', {}, False),
        ('CVE-2026-108107 phpnuxbill radius sqli', 'POST', '/radius.php', '', {}, False),
        ('CVE-2026-108107 phpnuxbill radius sqli', 'GET', '/radius.php?x=SLEEP(3)', '', {}, False),
        ('CVE-2026-108107 phpnuxbill radius sqli', 'POST', '/other.php',
         "username=x'+OR+(SELECT+SLEEP(3))a)--", {}, False),
        # CVE-2026-150156 OpenCloud PROPFIND /archiver/ + 穿越序列
        ('CVE-2026-150156 opencloud archiver auth bypass', 'PROPFIND',
         '/archiver/..%2fcaldav/alice/?public-token=abc', '', {}, True),
        ('CVE-2026-150156 opencloud archiver auth bypass', 'PROPFIND',
         '/archiver/%252e%252e%252fcarddav/x/', '', {}, True),
        ('CVE-2026-150156 opencloud archiver auth bypass', 'PROPFIND', '/archiver/', '', {}, False),
        ('CVE-2026-150156 opencloud archiver auth bypass', 'PROPFIND', '/archiver/public/x', '', {}, False),
        ('CVE-2026-150156 opencloud archiver auth bypass', 'PROPFIND', '/caldav/..%2farchiver/', '', {}, False),
        ('CVE-2026-150156 opencloud archiver auth bypass', 'GET', '/archiver/..%2fcaldav/alice/', '', {}, False),
        ('CVE-2026-150156 opencloud archiver auth bypass', 'PROPFIND', '/archiverx/../caldav/', '', {}, False),
        # CVE-2020-15175 GLPI /front/pluginimage.send.php 真实 PoC 参数锚定 (plugin=.. / name=.htaccess)
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=..&name=.htaccess&clean', '', {}, True),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=..&name=index.php&clean', '', {}, True),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=%2e%2e&name=a.png', '', {}, True),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=myplugin&name=.htaccess', '', {}, True),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=myplugin&name=%2ehtaccess', '', {}, True),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=myplugin&name=logo.png', '', {}, False),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?type=image&path=images/icon.png', '', {}, False),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=myplugin&name=files/icon.png', '', {}, False),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=..data&name=logo.png', '', {}, False),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/front/pluginimage.send.php?plugin=myplugin&name=.htaccess2', '', {}, False),
        ('CVE-2020-15175 glpi pluginimage traversal', 'GET',
         '/other/pluginimage.send.php?plugin=..&name=.htaccess', '', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:60], body[:40], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def test_pr18_20261231(rules):
    """2026-12-31 PR#18 LLM 旁路草稿人工复核入库 (2 条: TimeTracker SAML 登录绕过 / Youtube-dl-REST locale 命令注入; 162000/160797 高误拦拒绝)。"""
    cases = [
        # CVE-2026-161356 TimeTracker POST /login username 无 password 绕过 (人工收紧: uri eq + 任意用户名 + 参数名锚定 NOT)
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'username=admin', {}, True),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login?next=/', 'username=john.doe', {}, True),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'username=%61dmin', {}, True),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'username=admin&x=password', {}, True),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'username=admin&passwordless=1', {}, True),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'username=admin&password=secret', {}, False),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'username=admin&password=', {}, False),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'xusername=admin', {}, False),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/login', 'password=secret', {}, False),
        ('CVE-2026-161356 timetracker saml login bypass', 'GET', '/login?username=admin', '', {}, False),
        ('CVE-2026-161356 timetracker saml login bypass', 'POST', '/api/login', 'username=admin', {}, False),
        # CVE-2026-162577 Youtube-dl-REST POST /y2b/subtitle JSON locale 单引号 + shell 元字符
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"id":"abcdefghijk","ext":".vtt","type":"native","locale":"en\';cat /etc/passwd"}', {}, True),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en\'$(id)"}', {}, True),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en\'|id"}', {}, True),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale" : "en\';id"}', {}, True),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en\\u0027;id"}', {}, True),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en\'\\nid"}', {}, True),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en_US"}', {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en-US"}', {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en\'"}', {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"locale":"en","x":"\';id"}', {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         '{"lang_locale":"en\';id"}', {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/y2b/subtitle',
         "locale=en';cat%20/etc/passwd", {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'GET',
         '/y2b/subtitle?locale=en\';id', '', {}, False),
        ('CVE-2026-162577 youtube-dl-rest subtitle locale command injection', 'POST', '/other/subtitle',
         '{"locale":"en\';id"}', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:60], body[:50], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def test_pr19_20261231(rules):
    """2026-12-31 PR#19 人工复核入库 (11 条: 162879/162950 CI 草稿收紧, 162739/162740/162941 人工补录, 162899/163495/163641/163644/163464/163465 队列消化收紧)。"""
    cases = [
        # CVE-2026-162879 Magic download-pdf/download-txt file 路径穿越
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-txt?file=../../../../config/appsettings.json', None, {}, True),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/system/openai/download-pdf?file=..%2f..%2fconfig/appsettings.json', None, {}, True),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-pdf?file=..%5c..%5cconfig', None, {}, True),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-txt?file=%2e%2e%2fconfig', None, {}, True),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-txt?file=report.pdf', None, {}, False),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-txt?file=..report.pdf', None, {}, False),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-other?file=../../x', None, {}, False),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-pdf', '{"file":"../../config/appsettings.json"}',
         {'Content-Type': 'application/json'}, True),
        ('CVE-2026-162879 magic openai download path traversal', 'GET',
         '/magic/system/openai/download-pdf', '{"file":"report.pdf"}',
         {'Content-Type': 'application/json'}, False),
        # CVE-2026-162950 Tenda AC15 WifiExtraSet wpapsk_crypto 超长溢出
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'POST',
         '/goform/WifiExtraSet', 'wpapsk_crypto=' + 'A' * 1500, {}, True),
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'POST',
         '/goform/WifiExtraSet', 'wl_mode=apclient&wpapsk_crypto=' + 'A' * 64, {}, True),
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'POST',
         '/goform/WifiExtraSet', 'wpapsk_crypto=' + 'A' * 32, {}, False),
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'POST',
         '/goform/WifiExtraSet', 'wl_mode=apclient&wpapsk_crypto=tkip%26aes', {}, False),
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'POST',
         '/goform/WifiExtraSet', 'ssid=test&wpapsk_key=12345678', {}, False),
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'POST',
         '/goform/OtherSet', 'wpapsk_crypto=' + 'A' * 1500, {}, False),
        ('CVE-2026-162950 tenda ac15 wifi_extraset wpapsk_crypto overflow', 'GET',
         '/goform/WifiExtraSet?wpapsk_crypto=' + 'A' * 1500, None, {}, True),
        # CVE-2026-162739 ICP DAS UA-2200 Lan1/Lan2_SetIpv4StaticIp ParameterArray cmdi
        ('CVE-2026-162739 icp das ua-2200 lan static ip cmdi', 'GET',
         '/CGI?RestApi=Lan1_SetIpv4StaticIp&ParameterArray=192.168.1.10;id>/dev/shm/inj.txt;#$255.255.255.0$192.168.1.1', None, {}, True),
        ('CVE-2026-162739 icp das ua-2200 lan static ip cmdi', 'GET',
         '/CGI?RestApi=Lan2_SetIpv4StaticIp&ParameterArray=192.168.2.10%3Bid%3B%23255.255.255.0$192.168.2.1', None, {}, True),
        ('CVE-2026-162739 icp das ua-2200 lan static ip cmdi', 'GET',
         '/CGI?RestApi=Lan1_SetIpv4StaticIp&ParameterArray=192.168.1.10%60id%60%23255.255.255.0', None, {}, True),
        ('CVE-2026-162739 icp das ua-2200 lan static ip cmdi', 'GET',
         '/CGI?RestApi=Lan1_SetIpv4StaticIp&ParameterArray=192.168.1.10$255.255.255.0$192.168.1.1', None, {}, False),
        ('CVE-2026-162739 icp das ua-2200 lan static ip cmdi', 'GET',
         '/CGI?RestApi=Other&ParameterArray=192.168.1.10;id', None, {}, False),
        ('CVE-2026-162739 icp das ua-2200 lan static ip cmdi', 'GET',
         '/other?RestApi=Lan1_SetIpv4StaticIp&ParameterArray=192.168.1.10;id', None, {}, False),
        # CVE-2026-162740 ICP DAS UA-5200 GetWebAllLink ParameterArray cmdi
        ('CVE-2026-162740 icp das ua-5200 getweballlink cmdi', 'GET',
         '/CGI?RestApi=GetWebAllLink&ParameterArray=Third_Party_css%3Bid%3B', None, {}, True),
        ('CVE-2026-162740 icp das ua-5200 getweballlink cmdi', 'GET',
         '/CGI?RestApi=GetWebAllLink&ParameterArray=Third_Party_css;id;', None, {}, True),
        ('CVE-2026-162740 icp das ua-5200 getweballlink cmdi', 'GET',
         '/CGI?RestApi=GetWebAllLink&ParameterArray=Third_Party_css', None, {}, False),
        ('CVE-2026-162740 icp das ua-5200 getweballlink cmdi', 'GET',
         '/CGI?RestApi=Other&ParameterArray=Third_Party_css;id', None, {}, False),
        # CVE-2026-162899 Streama PUT /profile/update.json 嵌套 user.password
        ('CVE-2026-162899 streama profile update mass assignment', 'PUT', '/profile/update.json',
         '{"id":2,"profileName":"x","user":{"id":1,"password":"newpass"}}', {}, True),
        ('CVE-2026-162899 streama profile update mass assignment', 'PUT', '/streama/profile/update.json',
         '{"id":2,"user":{"password":"x"}}', {}, True),
        ('CVE-2026-162899 streama profile update mass assignment', 'PUT', '/profile/update.json',
         'id=2&user.password=newpass', {}, True),
        ('CVE-2026-162899 streama profile update mass assignment', 'PUT', '/profile/update.json',
         'id=2&user%5Bpassword%5D=newpass', {}, True),
        ('CVE-2026-162899 streama profile update mass assignment', 'PUT', '/profile/update.json',
         '{"id":1,"profileName":"Main","profileLanguage":"en","isChild":false,"user":{"id":1}}', {}, False),
        ('CVE-2026-162899 streama profile update mass assignment', 'PUT', '/profile/update.json',
         '{"id":1,"profileName":"Main"}', {}, False),
        ('CVE-2026-162899 streama profile update mass assignment', 'POST', '/profile/update.json',
         '{"user":{"id":1,"password":"x"}}', {}, False),
        # CVE-2026-162941 mall JWT alg:none 空签名令牌
        ('CVE-2026-162941 mall jwt alg none unsigned token', 'GET', '/admin/info', None,
         {'Authorization': 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.'}, True),
        ('CVE-2026-162941 mall jwt alg none unsigned token', 'GET', '/admin/info', None,
         {'Authorization': 'Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.'}, True),
        ('CVE-2026-162941 mall jwt alg none unsigned token', 'GET', '/admin/info', None,
         {'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.abc123'}, False),
        ('CVE-2026-162941 mall jwt alg none unsigned token', 'GET', '/admin/info', None,
         {'Authorization': 'Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.sig'}, False),
        ('CVE-2026-162941 mall jwt alg none unsigned token', 'GET', '/admin/info', None, {}, False),
        # CVE-2026-163495 ComfyUI-Login /userdata/ 与 /api/userdata/ 静态后缀绕过
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/userdata/leak.js', None, {}, True),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'POST',
         '/api/userdata/workflows%2Fprivate.json/move/leak.js', '', {}, True),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/api/userdata/leak.css', None, {}, True),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/userdata/leak.css.map', None, {}, True),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/api/userdata/leak.ico', None, {}, True),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/api/userdata/workflows/private.json', None, {}, False),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/userdata/comfy.settings.json', None, {}, False),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/assets/app.js', None, {}, False),
        ('CVE-2026-163495 comfyui-login userdata suffix auth bypass', 'GET', '/userdata/leak.js/', None, {}, False),
        # CVE-2026-163641 bark-server /push 批量推送 group 非字符串
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push',
         '{"device_keys":"k1,k2","group":123,"body":"hi"}', {'Content-Type': 'application/json'}, True),
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push',
         '{"device_keys":["k1","k2"],"group":true,"body":"hi"}', {'Content-Type': 'application/json'}, True),
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push',
         '{"device_keys":"k1,k2","group":null}', {'Content-Type': 'application/json'}, True),
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push',
         '{"device_keys":"k1,k2","group":"team","body":"hi"}', {'Content-Type': 'application/json'}, False),
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push',
         '{"device_key":"k1","group":123,"body":"hi"}', {'Content-Type': 'application/json'}, False),
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push',
         '{"device_keys":"k1,k2","body":"hi"}', {'Content-Type': 'application/json'}, False),
        ('CVE-2026-163641 bark-server push group type confusion', 'POST', '/push/extra',
         '{"device_keys":"k1","group":123}', {'Content-Type': 'application/json'}, False),
        # CVE-2026-163644 AnQiCMS /api/retailer/info retailer_id 越权
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'GET',
         '/api/retailer/info?retailer_id=1', None, {}, True),
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'GET',
         '/api/retailer/info?x=1&retailer_id=123', None, {}, True),
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'GET', '/api/retailer/info', None, {}, False),
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'GET',
         '/api/retailer/info?retailer_id=0', None, {}, False),
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'GET',
         '/api/retailer/info?retailer_id=abc', None, {}, False),
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'POST',
         '/api/retailer/info?retailer_id=1', None, {}, False),
        ('CVE-2026-163644 anqicms retailer info auth bypass', 'GET',
         '/api/retailer/statistics?retailer_id=1', None, {}, False),
        # CVE-2026-163464 Guaardvark POST /api/swarm/launch 缺失鉴权 (带认证头/会话不拦)
        ('CVE-2026-163464 guaardvark swarm launch missing auth', 'POST',
         '/api/swarm/launch', '{"plan":"x"}', {}, True),
        ('CVE-2026-163464 guaardvark swarm launch missing auth', 'POST',
         '/api/swarm/launch', '{"plan":"x"}', {'X-API-Key': 'dummy'}, False),
        ('CVE-2026-163464 guaardvark swarm launch missing auth', 'POST',
         '/api/swarm/launch', '{"plan":"x"}', {'Cookie': 'guaardvark_session_abc=1'}, False),
        ('CVE-2026-163464 guaardvark swarm launch missing auth', 'GET', '/api/swarm/launch', None, {}, False),
        ('CVE-2026-163464 guaardvark swarm launch missing auth', 'POST',
         '/api/swarm/status', '{"plan":"x"}', {}, False),
        # CVE-2026-163465 Guaardvark /api/plugins/ 写方法缺失鉴权 (带认证头/会话不拦)
        ('CVE-2026-163465 guaardvark plugins missing auth', 'POST', '/api/plugins/foo/start', '', {}, True),
        ('CVE-2026-163465 guaardvark plugins missing auth', 'PUT', '/api/plugins/foo/config', '{}', {}, True),
        ('CVE-2026-163465 guaardvark plugins missing auth', 'PATCH', '/api/plugins/foo/config', '{}', {}, True),
        ('CVE-2026-163465 guaardvark plugins missing auth', 'POST',
         '/api/plugins/foo/start', '', {'X-API-Key': 'dummy'}, False),
        ('CVE-2026-163465 guaardvark plugins missing auth', 'POST',
         '/api/plugins/foo/start', '', {'Cookie': 'guaardvark_session_abc=1'}, False),
        ('CVE-2026-163465 guaardvark plugins missing auth', 'GET', '/api/plugins/foo', None, {}, False),
        ('CVE-2026-163465 guaardvark plugins missing auth', 'POST', '/api/pluginsx/foo', '', {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:60], (body or '')[:50], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def test_pr20_20270101(rules):
    """2027-01-01 PR#20 人工复核入库 (3 条: 162750/163802 草稿收紧 + 162960 人工补录)。"""
    cases = [
        # CVE-2026-162750 InHand IR302 /tcpdump.cgi iface 命令注入
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/tcpdump.cgi',
         'action=capture&iface=any;id&count=10&option=', {}, True),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/tcpdump.cgi',
         'action=capture&iface=any%3Bid&count=10', {}, True),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/tcpdump.cgi',
         'action=capture&iface=any%24%28id%29&count=10', {}, True),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/tcpdump.cgi',
         'action=capture&iface=any%26id&count=10', {}, True),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/tcpdump.cgi',
         'action=capture&iface=any&count=10', {}, False),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/tcpdump.cgi',
         'action=capture&iface=eth0&count=10', {}, False),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'GET',
         '/tcpdump.cgi?action=capture&iface=any;id&count=10', None, {}, True),
        ('CVE-2026-162750 inhand ir302 tcpdump iface cmdi', 'POST', '/other.cgi',
         'action=capture&iface=any;id', {}, False),
        # CVE-2026-162960 Linksys RE6700 /goform/systemCommand 命令注入
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'POST', '/goform/systemCommand',
         'command=127.0.0.1&ping_times=1%27%3B+id+%3E+%2Ftmp%2Fpwned%3B+%23&ping_size=56', {}, True),
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'POST', '/goform/systemCommand',
         "command=127.0.0.1';id;#&ping_times=1&ping_size=56", {}, True),
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'POST', '/goform/systemCommand',
         'command=127.0.0.1&ping_times=1%27%7Cid&ping_size=56', {}, True),
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'POST', '/goform/systemCommand',
         'command=127.0.0.1&ping_times=4&ping_size=56', {}, False),
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'POST', '/goform/systemCommand',
         'command=127.0.0.1&ping_times=1%27&ping_size=56', {}, False),
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'POST', '/goform/pingstart',
         'command=127.0.0.1&ping_times=1%27%3Bid&ping_size=56', {}, False),
        ('CVE-2026-162960 linksys re6700 systemcommand cmdi', 'GET',
         '/goform/systemCommand?ping_times=1%27%3Bid', None, {}, False),
        # CVE-2026-163802 D-Link DCS-932L /cgi/common.cgi Currenttime 命令注入
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'GET',
         '/cgi/common.cgi?Currenttime=2099-01-01%3Bcat%3C/etc_ro/build%3E/tmp/pwned%3B%23', None, {}, True),
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'GET',
         '/cgi/common.cgi?Currenttime=2099-01-01;id;', None, {}, True),
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'POST', '/cgi/common.cgi',
         'Currenttime=2099-01-01%3Bid%3B', {}, True),
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'GET',
         '/cgi/common.cgi?Currenttime=2026-12-31', None, {}, False),
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'GET',
         '/cgi/common.cgi?Currenttime=2099-01-01%2012:00:00', None, {}, False),
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'GET',
         '/cgi/common.cgi?x=Currenttime=2099-01-01%3Bid', None, {}, False),
        ('CVE-2026-163802 dlink dcs-932l currenttime cmdi', 'GET',
         '/other/common.cgi?Currenttime=2099-01-01%3Bid', None, {}, False),
    ]
    bad = []
    by_rule = {}
    for rid, method, url, body, hdrs, expect in cases:
        by_rule.setdefault(rid, []).append((method, url, body, hdrs, expect))
        got = _eval_full(rules[rid], method, url, body, hdrs)
        if got != expect:
            bad.append((rid, method, url[:60], (body or '')[:50], expect, got))
    for rid, rcases in by_rule.items():
        print('%-4s %s (%d 例)' % ('PASS' if not any(
            _eval_full(rules[rid], m, u, b, h) != e for m, u, b, h, e in rcases) else 'FAIL',
            rid.split(' ')[1], len(rcases)))
    for b in bad:
        print('     bad:', b)
    return len(bad)


def main():
    rules = load_rules()
    passed = failed = 0
    for rid, uri, expect in CASES:
        got = rule_blocks(rules, rid, uri)
        label = '%s  %s' % (rid.split(' ')[1] if ' ' in rid else rid, uri.replace('\n', '\\n'))
        if expect is None:
            ok = got is None
            tag = 'SKIP' if ok else 'FAIL(应为 None, 得 %s)' % got
        else:
            ok = got is expect
            tag = 'PASS' if ok else 'FAIL(期望 %s, 得 %s)' % (expect, got)
        if ok:
            passed += 1
        else:
            failed += 1
        print('%-4s %s' % (tag, label))
    failed += test_crmeb_146604(rules)
    failed += test_roundcube_16651(rules)
    failed += test_geoserver_120705(rules)
    failed += test_llm_20261222(rules)
    failed += test_llm_20261223(rules)
    failed += test_brevo_14436(rules)
    failed += test_llm_20261224(rules)
    failed += test_llm_20261225(rules)
    failed += test_pr12_20261225(rules)
    failed += test_pr13_20261225(rules)
    failed += test_llm_20261226(rules)
    failed += test_pr14_20261226(rules)
    failed += test_llm_20261227(rules)
    failed += test_pr15_20261228(rules)
    failed += test_llm_20261228(rules)
    failed += test_pr16_20261229(rules)
    failed += test_pr17_20261229(rules)
    failed += test_pr18_20261231(rules)
    failed += test_pr19_20261231(rules)
    failed += test_pr20_20270101(rules)
    print('----')
    print('pass=%d fail=%d' % (passed, failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
