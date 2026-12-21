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
    print('----')
    print('pass=%d fail=%d' % (passed, failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
