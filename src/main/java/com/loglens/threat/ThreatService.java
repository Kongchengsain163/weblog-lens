package com.loglens.threat;

import com.loglens.log.LogRow;
import com.loglens.log.LogStore;
import com.loglens.log.TimeParse;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * 威胁规则引擎。
 * 关键修复点：事件类型筛选使用字符串精确相等（equals），杜绝
 * "webshell访问" 与 "webshell执行" 因 contains/前缀匹配互相串扰的问题。
 */
@Service
public class ThreatService {

    // ------- 精确类型名（UI 下拉与筛选一律使用这些常量做 equals 比对） -------
    public static final String T_SQLI      = "SQL注入";
    public static final String T_XSS       = "XSS攻击";
    public static final String T_CMDI      = "命令注入";
    public static final String T_TRAVERSAL = "路径遍历";
    public static final String T_SENSITIVE = "敏感文件访问";
    public static final String T_WS_ACCESS = "Webshell访问";
    public static final String T_WS_EXEC   = "Webshell执行";
    public static final String T_BRUTE     = "暴力破解";
    public static final String T_SCAN      = "端口扫描";
    public static final String T_SHELL     = "反弹Shell特征";

    public static final List<String> ALL_TYPES = java.util.Arrays.asList(
            T_SQLI, T_XSS, T_CMDI, T_TRAVERSAL, T_SENSITIVE,
            T_WS_ACCESS, T_WS_EXEC, T_BRUTE, T_SCAN, T_SHELL);

    private static final List<ThreatEvent> events = java.util.Collections.synchronizedList(new ArrayList<>());

    // ---------------- 规则正则 ----------------
    private static final Pattern P_SQLI = Pattern.compile(
            "(?i)(union[\\s+%]+select|(?:'|%27)\\s*(?:or|and)[\\s+%]+[\\d'\"]|and[\\s+%]+1\\s*=\\s*1|or[\\s+%]+1\\s*=\\s*1" +
            "|sleep\\(|benchmark\\(|waitfor[\\s+%]+delay|information_schema|load_file|concat\\s*\\(\\s*0x" +
            "|xp_cmdshell|order[\\s+%]+by[\\s+%]+\\d|group[\\s+%]+by|updatexml|extractvalue|floor\\s*\\(\\s*rand)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern P_XSS = Pattern.compile(
            "(?i)(<\\s*script|<\\s*/\\s*script|onerror\\s*=|onload\\s*=|onmouse\\w*\\s*=|onclick\\s*=" +
            "|javascript\\s*:|alert\\s*\\(|document\\.cookie|document\\.write|eval\\s*\\(" +
            "|%3C\\s*script|String\\.fromCharCode|<\\s*img[^>]*src|<\\s*svg|<\\s*iframe)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern P_CMDI = Pattern.compile(
            "(?i)(?:;|%3B|\\||%7C|`|%60|&amp;|&&|\\$\\s*\\(\\s*|%24\\s*\\(\\s*)\\s*" +
            "(?:cat|ls\\b|id\\b|whoami|pwd\\b|wget|curl|nc\\b|bash|sh\\b|rm\\b|ping|uname|chmod|chown|kill\\b|touch|python|perl|ruby)" +
            "|%0a\\s*(?:cat|ls|id|whoami|wget|curl|nc|bash|sh|rm|uname)|(?:wget|curl)\\s+https?://|%0d%0a",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern P_TRAVERSAL = Pattern.compile(
            "(?i)(\\.\\./|%2e%2e%2f|%2e%2e/|\\.\\.\\\\|%2e\\\\|\\.\\.%5c|%2e%2e%5c|\\.\\./\\.\\.|etc/passwd|win\\.ini|boot\\.ini)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern P_SENSITIVE = Pattern.compile(
            "(?i)(/\\.git/|/\\.git$|/\\.env|/\\.svn/|/\\.hg/|/\\.DS_Store|\\.htaccess|\\.htpasswd|web\\.config" +
            "|id_rsa|authorized_keys|\\.aws/|\\.ssh/|/etc/shadow|/etc/passwd|\\.bak$|\\.sql$|\\.sql\\.gz|\\.tar\\.gz$|\\.zip$|\\.rar$" +
            "|backup\\.|\\.dump|phpinfo|\\.ini$|\\.log$|\\.swp|~$|\\.idea/|\\.DS_|\\.gitignore$|composer\\.lock|\\.gitattributes)",
            Pattern.CASE_INSENSITIVE);
    /** webshell 文件名特征（Webshell访问：URI 文件名命中；扩展名必填，避免误判普通页面） */
    private static final Pattern P_WS_NAME = Pattern.compile(
            "(?i)/(?:[a-z0-9_.%-]*(?:shell|cmd|wso|behinder|godzilla|antsword|backdoor|trojan|hack|rce|knife)" +
            "[a-z0-9_.%~-]*\\.(?:php\\d?|jsp|jspx|asp|aspx|ashx|asmx|cer|cdx|war)" +
            "|[a-z0-9]{1,2}\\.(?:php\\d?|jsp|jspx|asp|aspx)(?:$|[?/&#])" +
            "|\\.%70ost|pass\\.php|console\\.php|adminer\\.php|phpmyadmin(?:/|$)|fallback\\.php|newfile\\.php)",
            Pattern.CASE_INSENSITIVE);
    /** webshell 执行特征（Webshell执行：POST + 参数/UA 命中） */
    private static final Pattern P_WS_EXEC = Pattern.compile(
            "(?i)(?:\\b(?:cmd|exec|eval|assert|passthru|system|shell_exec|base64_decode|gzinflate|str_rot13|" +
            "preg_replace.*e['\"/]|call_user_func)\\s*[=(]|\\bz[01]\\b=|\\baction=upload|\\{@?eval|@\\s*eval|" +
            "assert\\s*\\(|create_function|\\bfile_put_contents|\\bfwrite|Proc_Open|COMSPEC)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern P_WS_UA = Pattern.compile(
            "(?i)(antsword|behinder|godzilla|china.?chopper|wscan|havij|sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern P_REVSHELL = Pattern.compile(
            "(?i)(bash\\s+-i[\\s+%>&]|/dev/tcp/|nc\\s+-e|mkfifo|socket\\.socket|fsockopen|" +
            "pty\\.spawn|import\\s+socket|sh\\s+-i[\\s+%>&]|socat)",
            Pattern.CASE_INSENSITIVE);

    // ---------------- 分析 ----------------

    /** 全量分析（导入完成后调用），产出事件列表与聚合概览。逐行规则并行执行 */
    public synchronized void analyze(List<LogRow> rows, LogStore store) {
        analyze(rows, store, null);
    }

    /** 带进度回调的分析（progress 接收已分析行数，用于导入进度条）；progress 可为 null */
    public synchronized void analyze(List<LogRow> rows, LogStore store, java.util.function.IntConsumer progress) {
        events.clear();
        List<LogRow> list = rows;
        java.util.concurrent.atomic.AtomicInteger pc = new java.util.concurrent.atomic.AtomicInteger();
        java.util.stream.Stream<LogRow> st = (list.size() > 20_000)
                ? list.parallelStream() : list.stream();
        List<ThreatEvent> found = st.map(r -> {
            int v = pc.incrementAndGet();
            if (progress != null && (v & 4095) == 0) progress.accept(v);
            return classify(r);
        }).filter(java.util.Objects::nonNull)
                .collect(java.util.stream.Collectors.toList());
        events.addAll(found);
        if (progress != null) progress.accept(list.size());
        // 窗口规则：暴力破解 / 端口扫描
        windowRules(list);
    }

    /** 单行分类：返回事件或 null（每行最多归入最强一类） */
    private ThreatEvent classify(LogRow r) {
        String probe = (r.uri == null ? "" : r.uri) + " " + (r.referer == null ? "" : r.referer);
        String ua = r.ua == null ? "" : r.ua;
        if (P_WS_EXEC.matcher(r.uri == null ? "" : r.uri).find()
                || ("POST".equals(r.method) && P_WS_EXEC.matcher(probe).find())
                || ("POST".equals(r.method) && P_WS_UA.matcher(ua).find())
                || P_REVSHELL.matcher(probe).find()) {
            return mk(r, P_REVSHELL.matcher(probe).find() ? T_SHELL : T_WS_EXEC, "高危",
                    hitDetail(probe, ua, T_WS_EXEC));
        }
        if (P_SQLI.matcher(probe).find())      return mk(r, T_SQLI, "高危", hitDetail(probe, ua, T_SQLI));
        if (P_CMDI.matcher(probe).find())      return mk(r, T_CMDI, "高危", hitDetail(probe, ua, T_CMDI));
        if (P_XSS.matcher(probe).find())       return mk(r, T_XSS, "中危", hitDetail(probe, ua, T_XSS));
        if (P_TRAVERSAL.matcher(probe).find()) return mk(r, T_TRAVERSAL, "中危", hitDetail(probe, ua, T_TRAVERSAL));
        if (P_WS_NAME.matcher(r.uri == null ? "" : r.uri).find()) {
            return mk(r, T_WS_ACCESS, "中危", hitDetail(r.uri, ua, T_WS_ACCESS));
        }
        if (P_SENSITIVE.matcher(r.uri == null ? "" : r.uri).find()
                || P_WS_UA.matcher(ua).find()) {
            return mk(r, T_SENSITIVE, "中危", hitDetail(r.uri, ua, T_SENSITIVE));
        }
        return null;
    }

    private ThreatEvent mk(LogRow r, String type, String level, String detail) {
        return new ThreatEvent(r.t, type, level, r.ip, r.method, r.uri, r.status, r.ua, detail);
    }

    private void add(LogRow r, String type, String level, String detail) {
        events.add(new ThreatEvent(r.t, type, level, r.ip, r.method, r.uri, r.status, r.ua, detail));
    }

    private static String hitDetail(String probe, String ua, String type) {
        String src = probe == null ? "" : probe;
        java.util.regex.Matcher m = null;
        switch (type) {
            case T_SQLI:      m = P_SQLI.matcher(src); break;
            case T_XSS:       m = P_XSS.matcher(src); break;
            case T_CMDI:      m = P_CMDI.matcher(src); break;
            case T_TRAVERSAL: m = P_TRAVERSAL.matcher(src); break;
            case T_WS_EXEC:   m = P_WS_EXEC.matcher(src); break;
            case T_SHELL:     m = P_REVSHELL.matcher(src); break;
            default: break;
        }
        String hit = "";
        if (type.equals(T_WS_EXEC) || type.equals(T_SENSITIVE)) {
            java.util.regex.Matcher mu = P_WS_UA.matcher(ua == null ? "" : ua);
            if (mu.find()) hit = mu.group();
        }
        if (m == null) m = P_SENSITIVE.matcher(src);
        if (m.find()) {
            String g = m.group();
            if (g.length() > 60) g = g.substring(0, 60);
            return hit.isEmpty() ? g : (hit + " / " + g);
        }
        return hit.isEmpty() ? type : hit;
    }

    private void windowRules(List<LogRow> rows) {
        // 按 IP 聚集（排序后滑动 60s 窗口，避免固定分钟桶在边界处拆分）
        Map<String, List<LogRow>> authFail = new HashMap<>();
        Map<String, List<LogRow>> probe = new HashMap<>();
        for (LogRow r : rows) {
            if (r.t == TimeParse.UNKNOWN) continue;
            if (r.status == 401 || r.status == 403) {
                authFail.computeIfAbsent(r.ip, k -> new ArrayList<>()).add(r);
            }
            probe.computeIfAbsent(r.ip, k -> new ArrayList<>()).add(r);
        }
        // 暴力破解：60s 内 >= 10 次 401/403
        for (Map.Entry<String, List<LogRow>> e : authFail.entrySet()) {
            List<LogRow> ls = e.getValue();
            ls.sort((a, b) -> Long.compare(a.t, b.t));
            int i = 0;
            while (i < ls.size()) {
                int j = i;
                while (j < ls.size() && ls.get(j).t - ls.get(i).t <= 60_000L) j++;
                int cnt = j - i;
                if (cnt >= 10) {
                    LogRow first = ls.get(i);
                    events.add(new ThreatEvent(first.t, T_BRUTE, "低危", e.getKey(), first.method,
                            first.uri, first.status, first.ua,
                            "60秒内 " + cnt + " 次 401/403 认证失败"));
                    i = j; // 该窗口已产出事件，跳过内部子窗口
                } else {
                    i++;
                }
            }
        }
        // 端口扫描：60s 内 >= 50 个不同路径/资源
        for (Map.Entry<String, List<LogRow>> e : probe.entrySet()) {
            List<LogRow> ls = e.getValue();
            ls.sort((a, b) -> Long.compare(a.t, b.t));
            int i = 0, j = 0;
            Map<String, Integer> inWin = new HashMap<>();
            while (i < ls.size()) {
                // 扩张窗口
                while (j < ls.size() && ls.get(j).t - ls.get(i).t <= 60_000L) {
                    inWin.merge(ls.get(j).uri, 1, Integer::sum);
                    j++;
                }
                if (inWin.size() >= 50) {
                    LogRow first = ls.get(i);
                    events.add(new ThreatEvent(first.t, T_SCAN, "低危", e.getKey(), first.method, first.uri,
                            first.status, first.ua, "60秒内探测 " + inWin.size() + " 个不同路径/资源"));
                    inWin.clear();  // 该窗口已产出事件，整窗跳过
                    i = j;
                } else {
                    String dropUri = ls.get(i).uri;
                    int c = inWin.merge(dropUri, -1, Integer::sum);
                    if (c <= 0) inWin.remove(dropUri);
                    i++;
                }
            }
        }
    }

    public int eventCount() { return events.size(); }

    /** 全部事件快照（趋势图用） */
    public List<ThreatEvent> allEvents() {
        synchronized (events) { return new ArrayList<>(events); }
    }

    // ---------------- 查询（类型/等级/方法均精确 equals 匹配） ----------------

    public List<ThreatEvent> filterEvents(String type, String level, String method, Set<Object> ips,
                                          Integer status, long timeFrom, long timeTo, boolean sortDesc) {
        List<ThreatEvent> snapshot;
        synchronized (events) { snapshot = new ArrayList<>(events); }
        java.util.Comparator<ThreatEvent> byTime = java.util.Comparator.comparingLong(e -> e.t);
        java.util.stream.Stream<ThreatEvent> st = (snapshot.size() > 20_000)
                ? snapshot.parallelStream() : snapshot.stream();
        return st.filter(ev -> {
            if (type != null && !type.isEmpty() && !type.equals(ev.type)) return false;   // 精确匹配
            if (level != null && !level.isEmpty() && !level.equals(ev.level)) return false;
            if (method != null && !method.isEmpty() && !method.equals(ev.method)) return false;
            if (ips != null && !ips.isEmpty() && !IpUtil.matchAny(ev.ip, ips)) return false;
            if (status != null && status > 0 && ev.status != status) return false;
            if (timeFrom > 0 && ev.t < timeFrom) return false;
            if (timeTo > 0 && ev.t > timeTo) return false;
            return true;
        })
        // 关键修复：按时间排序输出（默认降序=最新在前）。
        // 事件原始顺序为“逐行检测(乱序并行收集) + 窗口规则(按IP分组、组内升序)追加”，
        // 不排序时暴力破解/端口扫描会把最早的事件排在列表最前，造成“4月就有记录”的观感。
        .sorted(sortDesc ? byTime.reversed() : byTime)
        .collect(Collectors.toList());
    }

    public Map<String, Object> overview() {
        List<ThreatEvent> list = allEvents();
        Map<String, Long> byType = new LinkedHashMap<>();
        Map<String, Long> byLevel = new LinkedHashMap<>();
        for (String t : ALL_TYPES) byType.put(t, 0L);
        Map<String, Long> ipCnt = new HashMap<>();
        Map<Long, Long> hourly = new TreeMap<>();
        for (ThreatEvent ev : list) {
            byType.merge(ev.type, 1L, Long::sum);
            byLevel.merge(ev.level, 1L, Long::sum);
            ipCnt.merge(ev.ip, 1L, Long::sum);
            if (ev.t != TimeParse.UNKNOWN) hourly.merge(ev.t / 3600000L * 3600000L, 1L, Long::sum);
        }
        List<Map.Entry<String, Long>> topIp = new ArrayList<>(ipCnt.entrySet());
        topIp.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        List<Map<String, Object>> topIps = new ArrayList<>();
        for (int i = 0; i < Math.min(topIp.size(), 10); i++) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ip", topIp.get(i).getKey()); m.put("count", topIp.get(i).getValue());
            topIps.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", list.size());
        out.put("byType", byType);
        out.put("byLevel", byLevel);
        out.put("topIps", topIps);
        List<Map<String, Object>> hourlyList = new ArrayList<>();
        for (Map.Entry<Long, Long> e : hourly.entrySet()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("t", e.getKey()); m.put("time", TimeParse.fmt(e.getKey())); m.put("count", e.getValue());
            hourlyList.add(m);
        }
        out.put("hourly", hourlyList);
        return out;
    }

    public void clearEvents() { events.clear(); }

    // ---------------- IP 工具（CIDR） ----------------

    public static final class IpUtil {
        private IpUtil() {}

        /** 解析 "1.2.3.4, 10.0.0.0/8" 形式的表达式为可匹配集合（含 CIDR 数组） */
        public static Set<Object> parseExpr(String expr) {
            Set<Object> out = new HashSet<>();
            if (expr == null || expr.trim().isEmpty()) return out;
            for (String part : expr.split("[,，\\s]+")) {
                part = part.trim();
                if (part.isEmpty()) continue;
                if (part.contains("/")) {
                    long[] cidr = toCidr(part);
                    if (cidr != null) out.add(cidr);
                } else if (part.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
                    out.add(toLong(part));
                } else if (!part.isEmpty()) {
                    out.add(part); // 非 IPv4：字符串精确匹配
                }
            }
            return out;
        }

        public static boolean matchAny(String ip, Set<Object> rules) {
            if (ip == null || rules == null || rules.isEmpty()) return false;
            long v = toLong(ip);
            for (Object rule : rules) {
                if (rule instanceof Long) { if (((Long) rule) == v) return true; }
                else if (rule instanceof long[]) {
                    long[] c = (long[]) rule;
                    if (v >= 0 && (v & c[1]) == c[0]) return true;
                } else if (ip.equals(rule.toString())) return true;
            }
            return false;
        }

        static long toLong(String ip) {
            String[] p = ip.split("\\.");
            if (p.length != 4) return -1;
            long v = 0;
            for (String s : p) {
                try { int o = Integer.parseInt(s.trim()); if (o < 0 || o > 255) return -1; v = (v << 8) | o; }
                catch (Exception e) { return -1; }
            }
            return v;
        }

        static long[] toCidr(String expr) {
            String[] pp = expr.split("/");
            if (pp.length != 2) return null;
            long base = toLong(pp[0]);
            int bits;
            try { bits = Integer.parseInt(pp[1].trim()); } catch (Exception e) { return null; }
            if (base < 0 || bits < 0 || bits > 32) return null;
            long mask = bits == 0 ? 0L : (0xFFFFFFFFL << (32 - bits)) & 0xFFFFFFFFL;
            return new long[]{ base & mask, mask };
        }
    }
}
