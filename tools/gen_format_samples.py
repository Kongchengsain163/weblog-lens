#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多格式样例访问日志生成器：为每种支持的格式生成一份可验证的样例文件。

用法:
    python3 gen_format_samples.py [输出目录]

每份样例都包含少量攻击特征（sqlmap UA、SQL注入、路径穿越），便于检索功能验证。
"""
import random
import sys
import os
import datetime

random.seed(42)

IPS = ["112.10.228.186", "223.104.137.55", "119.123.67.217", "45.155.205.233",
       "185.220.101.34", "112.10.140.181", "222.186.30.12"]
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
    "sqlmap/1.7#stable (http://sqlmap.org)",
    "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
]
REFS = ["-", "https://www.example.com/news", "https://cn.bing.com/search?q=demo", "http://evil.example.com/scan"]
PATHS = ["/", "/index.html", "/login", "/api/user/info", "/api/order/list", "/static/js/app.js",
         "/api/search?q=keyword", "/api/product/123", "/admin/dashboard", "/favicon.ico"]
ATTACKS = [
    ("/api/user?id=1%20UNION%20SELECT%20password%20FROM%20users--", "GET", 200),
    ("/download?file=../../../../etc/passwd", "GET", 404),
    ("/api/login?user=admin%27%20AND%20SLEEP(5)--&pass=x", "POST", 500),
    ("/manager/html", "GET", 403),
]
METHODS = ["GET", "GET", "GET", "POST", "HEAD"]
STATUS_W = [(200, 80), (301, 3), (304, 5), (400, 2), (403, 2), (404, 5), (500, 3)]


def wstatus():
    r = random.random() * 100
    acc = 0
    for s, w in STATUS_W:
        acc += w
        if r <= acc:
            return s
    return 200


def pick_request():
    """返回 (path, method, status, ua, referer)，2% 概率为攻击请求"""
    ua = random.choice(UAS)
    ref = random.choice(REFS)
    if random.random() < 0.02:
        p, m, st = random.choice(ATTACKS)
        ua = "sqlmap/1.7#stable (http://sqlmap.org)"
    else:
        p = random.choice(PATHS)
        m = random.choice(METHODS)
        st = wstatus()
    return p, m, st, ua, ref


def ts_rand(t0):
    return t0 + datetime.timedelta(seconds=random.randrange(0, 86400))


def gen_combined(n, t0, trailing_time=True):
    lines = []
    for i in range(n):
        p, m, st, ua, ref = pick_request()
        t = ts_rand(t0)
        size = random.randrange(200, 60000) if st != 304 else random.randrange(100, 900)
        line = '%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s"' % (
            random.choice(IPS), t.strftime("%d/%b/%Y:%H:%M:%S +0800"), m, p, st, size, ref, ua)
        if trailing_time:
            line += " " + str(round(random.uniform(0.001, 0.6), 3))
        lines.append(line)
    return lines


def gen_common(n, t0):
    lines = []
    for i in range(n):
        p, m, st, _, _ = pick_request()
        t = ts_rand(t0)
        size = random.randrange(200, 60000)
        lines.append('%s - - [%s] "%s %s HTTP/1.1" %d %d' % (
            random.choice(IPS), t.strftime("%d/%b/%Y:%H:%M:%S +0800"), m, p, st, size))
    return lines


def gen_tomcat(n, t0):
    """Tomcat AccessLogValve: %{yyyy-MM-dd HH:mm:ss}t 裸时间 + %D 微秒响应时间（无引号 Referer/UA）"""
    lines = []
    for i in range(n):
        p, m, st, _, _ = pick_request()
        t = ts_rand(t0)
        size = random.randrange(200, 60000)
        us = random.randrange(2000, 900000)  # %D 微秒
        lines.append('%s - %s "%s %s HTTP/1.1" %d %d %s' % (
            random.choice(IPS), t.strftime("%Y-%m-%d %H:%M:%S"), m, p, st, size, us))
    return lines


def gen_tomcat_combined(n, t0):
    """Tomcat combined + %D：%h %l %u %t "%r" %s %b "%{Referer}i" "%{User-Agent}i" %D（时间带中括号）"""
    lines = []
    for i in range(n):
        p, m, st, ua, ref = pick_request()
        t = ts_rand(t0)
        size = random.randrange(200, 60000)
        us = random.randrange(2000, 900000)
        lines.append('%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s" %s' % (
            random.choice(IPS), t.strftime("%d/%b/%Y:%H:%M:%S +0800"), m, p, st, size, ref, ua, us))
    return lines


def gen_jboss(n, t0):
    """JBoss Web Valve: pattern="%h %t "%r" %s %b"（无 ident 字段，时间带中括号）"""
    lines = []
    for i in range(n):
        p, m, st, _, _ = pick_request()
        t = ts_rand(t0)
        size = random.randrange(200, 60000)
        lines.append('%s [%s] "%s %s HTTP/1.1" %d %d' % (
            random.choice(IPS), t.strftime("%d/%b/%Y:%H:%M:%S +0800"), m, p, st, size))
    return lines


IIS_FIELDS = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "
              "cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken")


def split_uri(p):
    if "?" in p:
        stem, q = p.split("?", 1)
        return stem, q
    return p, "-"


def gen_iis(n, t0):
    lines = [
        "#Software: Microsoft Internet Information Services 10.0",
        "#Version: 1.0",
        "#Date: " + t0.strftime("%Y-%m-%d %H:%M:%S"),
        "#Fields: " + IIS_FIELDS,
    ]
    for i in range(n):
        p, m, st, ua, ref = pick_request()
        stem, q = split_uri(p)
        t = ts_rand(t0)
        size = random.randrange(200, 60000)
        taken = random.randrange(5, 900)
        if random.random() < 0.5:
            ua_tok = '"' + ua + '"'
        else:
            ua_tok = ua.replace(" ", "+")  # IIS 默认 + 编码
        ref_tok = '"' + ref + '"' if ref != "-" else "-"
        lines.append("%s 00:00:%02d 192.168.1.10 %s %s %s 80 - %s %s %s %d 0 0 %d %d %d" % (
            t.strftime("%Y-%m-%d"), t.second, m, stem, q, random.choice(IPS), ua_tok, ref_tok,
            st, size, random.randrange(300, 2000), taken))
    return lines


def gen_weblogic(n, t0):
    """WebLogic ELF 扩展：cs-uri 为完整URI"""
    lines = [
        "#Version: 1.0",
        "#Date: " + t0.strftime("%Y-%m-%d %H:%M:%S"),
        "#Fields: date time cs-method cs-uri sc-status sc-bytes time-taken cs(User-Agent) cs(Referer) c-ip",
    ]
    for i in range(n):
        p, m, st, ua, ref = pick_request()
        t = ts_rand(t0)
        size = random.randrange(200, 60000)
        taken = random.randrange(5, 900)
        if random.random() < 0.5:
            ua_tok = '"' + ua + '"'
        else:
            ua_tok = ua.replace(" ", "+")
        lines.append("%s %s %s %s %d %d %d %s - %s" % (
            t.strftime("%Y-%m-%d"), t.strftime("%H:%M:%S"), m, p, st, size, taken, ua_tok,
            random.choice(IPS)))
    return lines


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "sample-logs")
    os.makedirs(outdir, exist_ok=True)
    t0 = datetime.datetime(2025, 6, 21, 0, 0, 0)

    files = [
        ("sample-apache-combined.log", gen_combined(2000, t0, trailing_time=True)),
        ("sample-nginx-combined.log", gen_combined(2000, t0, trailing_time=False)),
        ("sample-apache-common.log", gen_common(1500, t0)),
        ("sample-tomcat.log", gen_tomcat(1200, t0)),
        ("sample-tomcat-combined.log", gen_tomcat_combined(1200, t0)),
        ("sample-jboss.log", gen_jboss(1500, t0)),
        ("sample-iis.log", gen_iis(2000, t0)),
        ("sample-weblogic.log", gen_weblogic(1500, t0)),
    ]
    for name, lines in files:
        p = os.path.join(outdir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
            f.write("\n")
        print("%s : %d lines" % (name, len(lines)))


if __name__ == "__main__":
    main()
