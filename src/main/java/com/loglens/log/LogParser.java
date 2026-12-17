package com.loglens.log;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 多格式访问日志解析器 + 格式自动检测。
 * 支持：Apache/Nginx Combined 与 Common(CLF)、Tomcat(CLF)、JBoss 访问日志（无 ident/user 的 CLF 变体）、
 *       Tomcat 自定义时间格式（无括号 ISO 时间）、IIS W3C 扩展(#Fields)、WebLogic W3C(#Fields)、
 *       JSON 行、通用空格分隔（date time ip method uri status bytes ...）。
 * 时间字段一律交给 TimeParse（带偏移则按偏移，无偏移按导入默认时区）。
 *
 * 解析策略：先按检测出的主格式解析；失败则逐行自适应兜底（混合中间件日志可整文件解析）。
 * W3C 数据行采用引号感知切分（UA/Referer 含空格时不串列），且要求 date/time 列为严格
 * yyyy-MM-dd / HH:mm:ss 格式，杜绝其他格式行被按列错位解析。
 */
public final class LogParser {

    public static final String FMT_COMBINED = "Apache/Nginx Combined (CLF)";
    public static final String FMT_IIS      = "IIS W3C 扩展日志";
    public static final String FMT_JBOSS    = "JBoss 访问日志(CLF 变体)";
    public static final String FMT_TOMCATV  = "Tomcat 自定义时间格式";
    public static final String FMT_JSON     = "JSON Lines";
    public static final String FMT_SPACE    = "通用空格分隔";
    public static final String FMT_UNKNOWN  = "混合/未知（逐行自适应）";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Apache/Nginx/Tomcat CLF： ip ident user [time] "req" status bytes ["ref" "ua"] [自定义附加字段...]
     *  行尾允许附加自定义字段（如 nginx $request_time、Tomcat %D 耗时），忽略不计 */
    private static final Pattern P_COMBINED = Pattern.compile(
            "^(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+\\[([^\\]]+)\\]\\s+\"([^\"]*)\"\\s+(\\d{3})\\s+(\\S+)" +
            "(?:\\s+\"([^\"]*)\"\\s+\"([^\"]*)\")?(?:\\s+\\S.*)?");

    /** JBoss 风格：ip [time] "req" status bytes ["ref" "ua"]（无 ident/user 字段） */
    private static final Pattern P_JBOSS = Pattern.compile(
            "^(\\S+)\\s+\\[([^\\]]+)\\]\\s+\"([^\"]*)\"\\s+(\\d{3})\\s+(\\S+)" +
            "(?:\\s+\"([^\"]*)\"\\s+\"([^\"]*)\")?");

    /** Tomcat 自定义时间风格：ip ident yyyy-MM-dd HH:mm:ss "req" status bytes [extra] */
    private static final Pattern P_TOMCATV = Pattern.compile(
            "^(\\S+)\\s+(\\S+)\\s+(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})(?:\\.\\d{1,3})?" +
            "\\s+\"([^\"]*)\"\\s+(\\d{3})\\s+(\\S+)(?:\\s+(\\S+))?");

    private static final Pattern P_DATE_COL = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");
    private static final Pattern P_TIME_COL = Pattern.compile("\\d{2}:\\d{2}:\\d{2}.*");

    private LogParser() {}

    // ------------------------------------------------------------------ 检测

    /** 对样例行做格式投票，返回命中率最高的格式名（要求可解析行中 >=60% 命中，否则混合模式） */
    public static DetectResult detect(List<String> samples) {
        int combined = 0, iis = 0, json = 0, space = 0, jboss = 0, tomcatv = 0, total = 0;
        List<W3CHeader> w3cList = new ArrayList<>();
        for (String line : samples) {
            String s = line.trim();
            if (s.isEmpty() || s.startsWith("#Software:") || s.startsWith("#Version:")
                    || s.startsWith("#Log-Type:") || s.startsWith("#Date:")) continue;
            if (s.startsWith("#Fields:")) { w3cList.add(W3CHeader.parse(s)); continue; }
            total++;
            if (!w3cList.isEmpty() && w3cAnyMatch(w3cList, s)) { iis++; continue; }
            if (s.charAt(0) == '{' && MAPPERreadOK(s)) json++;
            else if (P_COMBINED.matcher(s).matches()) combined++;
            else if (P_JBOSS.matcher(s).matches()) jboss++;
            else if (P_TOMCATV.matcher(s).matches()) tomcatv++;
            else if (looksSpace(s)) space++;
        }
        if (total == 0) return new DetectResult(FMT_UNKNOWN, 0);
        if (combined * 10 >= total * 6) return new DetectResult(FMT_COMBINED, combined * 100 / total);
        if (json * 10 >= total * 6)     return new DetectResult(FMT_JSON, json * 100 / total);
        if (iis * 10 >= total * 6)      return new DetectResult(FMT_IIS, iis * 100 / total);
        if (jboss * 10 >= total * 6)    return new DetectResult(FMT_JBOSS, jboss * 100 / total);
        if (tomcatv * 10 >= total * 6)  return new DetectResult(FMT_TOMCATV, tomcatv * 100 / total);
        if (space * 10 >= total * 6)    return new DetectResult(FMT_SPACE, space * 100 / total);
        return new DetectResult(FMT_UNKNOWN, 0);
    }

    private static boolean w3cAnyMatch(List<W3CHeader> list, String line) {
        for (W3CHeader h : list) if (h.matches(line)) return true;
        return false;
    }

    private static boolean MAPPERreadOK(String s) {
        try { MAPPER.readTree(s); return true; } catch (Exception e) { return false; }
    }

    private static boolean looksSpace(String s) {
        // date(10) ' ' time(8) ' ' ip ...
        if (s.length() < 22) return false;
        return Character.isDigit(s.charAt(0)) && Character.isDigit(s.charAt(3))
                && Character.isDigit(s.charAt(5)) && s.charAt(10) == ' '
                && Character.isDigit(s.charAt(11)) && s.charAt(19) == ' ';
    }

    public static final class DetectResult {
        public final String format;
        public final int hitRate;
        public DetectResult(String format, int hitRate) { this.format = format; this.hitRate = hitRate; }
    }

    // ------------------------------------------------------------------ 逐行解析

    /** 按检测格式解析一行；返回 null 表示该行无法解析（计入 skipped）。
     *  主格式失败时逐行自适应兜底，混合中间件日志可整文件解析。 */
    public static LogRow parseLine(String line, String format, ZoneId zonelessDefault,
                                   List<W3CHeader> w3cRefs) {
        String s = line.trim();
        if (s.isEmpty()) return null;
        if (s.startsWith("#")) {                          // IIS/WebLogic 元信息头
            if (s.startsWith("#Fields:") && w3cRefs != null) {
                try {
                    W3CHeader h = W3CHeader.parse(s);
                    if (!w3cRefs.contains(h)) w3cRefs.add(h);   // 文件任意位置的 #Fields 动态注册
                } catch (Exception ignore) {}
            }
            return null;                                  // 注释/头行计入 skipped
        }
        try {
            LogRow r = parseByFormat(s, format, zonelessDefault, w3cRefs);
            if (r != null) return r;
            return parseAdaptive(s, zonelessDefault, w3cRefs);
        } catch (Exception e) {
            return null;
        }
    }

    private static LogRow parseByFormat(String s, String format, ZoneId zdef, List<W3CHeader> w3cRefs) {
        if (FMT_JSON.equals(format)) return fromJson(s, zdef);
        if (FMT_COMBINED.equals(format)) return fromCombined(s, zdef);
        if (FMT_IIS.equals(format)) return fromW3CAny(s, w3cRefs, zdef);
        if (FMT_JBOSS.equals(format)) return fromJboss(s, zdef);
        if (FMT_TOMCATV.equals(format)) return fromTomcatV(s, zdef);
        if (FMT_SPACE.equals(format)) return fromSpace(s, zdef);
        return null;
    }

    /** 逐行自适应：按特征严格度从高到低尝试全部处理器 */
    private static LogRow parseAdaptive(String s, ZoneId zdef, List<W3CHeader> w3cRefs) {
        LogRow r = fromCombined(s, zdef); if (r != null) return r;
        r = fromJboss(s, zdef);           if (r != null) return r;
        r = fromTomcatV(s, zdef);         if (r != null) return r;
        r = fromJson(s, zdef);            if (r != null) return r;
        r = fromW3CAny(s, w3cRefs, zdef); if (r != null) return r;
        return fromSpace(s, zdef);
    }

    // Apache/Nginx/Tomcat CLF
    static LogRow fromCombined(String s, ZoneId zonelessDefault) {
        Matcher m = P_COMBINED.matcher(s);
        if (!m.matches()) return null;
        long t = TimeParse.parse(m.group(4), zonelessDefault);
        String[] mp = splitReq(m.group(5));
        int status = Integer.parseInt(m.group(6));
        long bytes = dashOrZero(m.group(7));
        String referer = dash(m.group(8));
        String ua = dash(m.group(9));
        return new LogRow(t, dash(m.group(1)), mp[0], mp[1], status, bytes, referer, ua);
    }

    // JBoss 访问日志（无 ident/user）
    static LogRow fromJboss(String s, ZoneId zonelessDefault) {
        Matcher m = P_JBOSS.matcher(s);
        if (!m.matches()) return null;
        long t = TimeParse.parse(m.group(2), zonelessDefault);
        String[] mp = splitReq(m.group(3));
        int status = Integer.parseInt(m.group(4));
        long bytes = dashOrZero(m.group(5));
        return new LogRow(t, dash(m.group(1)), mp[0], mp[1], status, bytes, dash(m.group(6)), dash(m.group(7)));
    }

    // Tomcat 自定义时间格式（无括号 ISO 时间）
    static LogRow fromTomcatV(String s, ZoneId zonelessDefault) {
        Matcher m = P_TOMCATV.matcher(s);
        if (!m.matches()) return null;
        long t = TimeParse.parse(m.group(3), zonelessDefault);
        String[] mp = splitReq(m.group(4));
        int status = Integer.parseInt(m.group(5));
        long bytes = dashOrZero(m.group(6));
        return new LogRow(t, dash(m.group(1)), mp[0], mp[1], status, bytes, "-", "-");
    }

    /** "GET /uri HTTP/1.1" -> {method, uri}；无方法时原样作为 uri */
    private static String[] splitReq(String req) {
        if (req == null || req.isEmpty() || req.equals("-")) return new String[]{"-", req == null ? "-" : req};
        String[] parts = req.split("\\s+");
        if (parts.length >= 2 && !parts[0].isEmpty()) return new String[]{parts[0], parts[1]};
        return new String[]{"-", req};
    }

    // JSON Lines
    static LogRow fromJson(String s, ZoneId zonelessDefault) {
        if (s.charAt(0) != '{') return null;
        JsonNode n;
        try { n = MAPPER.readTree(s); } catch (Exception e) { return null; }
        if (n == null || !n.isObject()) return null;
        long t = TimeParse.parse(firstText(n, "time", "timestamp", "@timestamp", "ts",
                "datetime", "date_time"), zonelessDefault);
        if (t == TimeParse.UNKNOWN) {
            JsonNode tn = firstNode(n, "time", "timestamp", "@timestamp", "ts");
            if (tn != null && tn.isNumber()) t = TimeParse.parse(String.valueOf(tn.longValue()), zonelessDefault);
        }
        String ip = firstText(n, "ip", "clientip", "client_ip", "remote_addr", "remoteAddress", "src_ip");
        String method = firstText(n, "method", "verb", "httpmethod", "request_method");
        String uri = firstText(n, "uri", "url", "path", "request_uri", "request");
        if (uri != null && uri.matches("\\S+\\s+\\S+(\\s+\\S+)?")) { // "GET /x HTTP/1.1" 整体
            String[] p = uri.split("\\s+");
            if (p.length >= 2 && method == null) method = p[0];
            uri = p[1];
        }
        int status = intOr0(firstText(n, "status", "resp_status", "sc_status", "status_code", "code"));
        long bytes = longOr0(firstText(n, "bytes", "size", "body_bytes_sent", "sc_bytes", "sent_bytes"));
        String referer = firstText(n, "referer", "referrer", "http_referer");
        String ua = firstText(n, "ua", "user_agent", "userAgent", "http_user_agent");
        return new LogRow(t, dash(ip), dash(method), dash(uri), status, bytes, dash(referer), dash(ua));
    }

    // 通用空格分隔：date time ip method uri status bytes [referer [...]]（referer/UA 可含空格）
    static LogRow fromSpace(String s, ZoneId zonelessDefault) {
        if (!looksSpace(s)) return null;
        String[] tok = s.split("\\s+");
        if (tok.length < 6) return null;
        long t = TimeParse.parse(tok[0] + " " + tok[1], zonelessDefault);
        String ip = tok[2], method = tok[3], uri = tok[4];
        int status = intOr0(tok[5]);
        long bytes = tok.length > 6 ? longOr0(tok[6]) : 0L;
        String referer = "-", ua = "-";
        if (tok.length > 7) {
            // 引号包裹则剥引号并拼接空格
            int idx = s.indexOf('"', 21);
            if (idx >= 0) {
                java.util.List<String> q = extractQuoted(s);
                referer = q.size() > 0 ? q.get(0) : "-";
                ua      = q.size() > 1 ? q.get(1) : "-";
            } else {
                referer = tok[7];
                ua = tok.length > 8 ? tok[8] : "-";
            }
        }
        return new LogRow(t, dash(ip), dash(method), dash(uri), status, bytes, dash(referer), dash(ua));
    }

    private static java.util.List<String> extractQuoted(String s) {
        java.util.List<String> out = new java.util.ArrayList<>();
        Matcher mm = Pattern.compile("\"([^\"]*)\"").matcher(s.substring(21));
        int lastEnd = -1;
        while (mm.find()) {
            if (lastEnd >= 0 && mm.start() > lastEnd && mm.start() - lastEnd > 2) break;
            out.add(mm.group(1));
            lastEnd = mm.end();
        }
        return out;
    }

    // IIS / WebLogic W3C
    public static final class W3CHeader {
        final String[] names;
        final Map<String, Integer> idx = new HashMap<>();
        private W3CHeader(String[] names) { this.names = names; for (int i = 0; i < names.length; i++) idx.put(names[i], i); }
        public static W3CHeader parse(String line) {
            String f = line.startsWith("#Fields:") ? line.substring(8).trim() : line.trim();
            return new W3CHeader(f.split("\\s+"));
        }
        int i(String key) { Integer v = idx.get(key); return v == null ? -1 : v; }
        /** 引号感知切分后字段数须与头一致（UA/Referer 含空格不串列） */
        boolean matches(String line) { return !line.startsWith("#") && splitW3C(line.trim()).length == names.length; }
    }

    /** 引号感知切分：双引号内的空格不作为分隔符（保留引号，由 stripQ 去除） */
    static String[] splitW3C(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inQ = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') { inQ = !inQ; cur.append(c); }
            else if (c == ' ' && !inQ && cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
            else if (!(c == ' ' && !inQ)) cur.append(c);   // 折叠连续空格
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out.toArray(new String[0]);
    }

    private static String stripQ(String v) {
        if (v == null || v.length() < 2) return v;
        if (v.charAt(0) == '"' && v.charAt(v.length() - 1) == '"') return v.substring(1, v.length() - 1);
        return v;
    }

    /** 按 W3C 头解析；date/time 列必须是严格 yyyy-MM-dd / HH:mm:ss，否则视为非 W3C 行返回 null */
    static LogRow fromW3C(String s, W3CHeader h, ZoneId zonelessDefault) {
        String[] f = splitW3C(s);
        if (f.length != h.names.length) return null;
        int iD = h.i("date"), iT = h.i("time");
        if (iD >= 0 && iT >= 0) {
            if (iD >= f.length || iT >= f.length) return null;
            if (!P_DATE_COL.matcher(f[iD]).matches() || !P_TIME_COL.matcher(f[iT]).matches()) return null;
            long t = TimeParse.parse(f[iD] + " " + f[iT], zonelessDefault);
            return buildW3CRow(f, h, t);
        }
        long t = TimeParse.parse(firstOf(f, h, "time", "date"), zonelessDefault);
        return buildW3CRow(f, h, t);
    }

    private static LogRow buildW3CRow(String[] f, W3CHeader h, long t) {
        String ip = h.i("c-ip") >= 0 && h.i("c-ip") < f.length ? f[h.i("c-ip")]
                : firstOf(f, h, "c-ip", "s-ip", "client-ip");
        String method = h.i("cs-method") >= 0 && h.i("cs-method") < f.length ? f[h.i("cs-method")] : "-";
        String uri;
        if (h.i("cs-uri") >= 0 && h.i("cs-uri") < f.length) {
            uri = f[h.i("cs-uri")];                       // WebLogic：整体 cs-uri 字段
        } else {
            String stem = h.i("cs-uri-stem") >= 0 && h.i("cs-uri-stem") < f.length ? f[h.i("cs-uri-stem")] : "";
            String query = h.i("cs-uri-query") >= 0 && h.i("cs-uri-query") < f.length ? f[h.i("cs-uri-query")] : "";
            uri = stem + (query != null && !query.isEmpty() && !query.equals("-") ? "?" + query : "");
        }
        int status = h.i("sc-status") >= 0 && h.i("sc-status") < f.length ? intOr0(f[h.i("sc-status")]) : 0;
        long bytes = h.i("sc-bytes") >= 0 && h.i("sc-bytes") < f.length ? longOr0(f[h.i("sc-bytes")]) : 0L;
        String referer = h.i("cs(Referer)") >= 0 && h.i("cs(Referer)") < f.length ? stripQ(f[h.i("cs(Referer)")]) : "-";
        String ua = h.i("cs(User-Agent)") >= 0 && h.i("cs(User-Agent)") < f.length ? stripQ(f[h.i("cs(User-Agent)")]) : "-";
        return new LogRow(t, dash(ip), dash(method), dash(uri.isEmpty() ? "-" : uri), status, bytes, dash(referer), dash(ua));
    }

    /** 依次尝试多个 #Fields 头（混合 IIS + WebLogic 的文件各自按自己的头解析） */
    static LogRow fromW3CAny(String s, List<W3CHeader> refs, ZoneId zonelessDefault) {
        if (refs == null || refs.isEmpty()) return null;
        for (W3CHeader h : refs) {
            LogRow r = fromW3C(s, h, zonelessDefault);
            if (r != null) return r;
        }
        return null;
    }

    private static String firstOf(String[] f, W3CHeader h, String... keys) {
        for (String k : keys) { int i = h.i(k); if (i >= 0 && i < f.length) return f[i]; }
        return "-";
    }

    // ------------------------------------------------------------------ utils

    private static String firstText(JsonNode n, String... keys) {
        JsonNode v = firstNode(n, keys);
        return v == null || v.isNull() ? null : v.asText();
    }
    private static JsonNode firstNode(JsonNode n, String... keys) {
        for (String k : keys) { JsonNode v = n.get(k); if (v != null && !v.isMissingNode()) return v; }
        return null;
    }
    private static String dash(String s) { return s == null || s.isEmpty() || s.equals("-") ? "-" : s; }
    private static long dashOrZero(String s) { return s == null || s.isEmpty() || s.equals("-") ? 0L : longOr0(s); }
    private static int intOr0(String s) { try { return s == null ? 0 : Integer.parseInt(s.trim()); } catch (Exception e) { return 0; } }
    private static long longOr0(String s) { try { return s == null ? 0L : Long.parseLong(s.trim()); } catch (Exception e) { return 0L; } }

    /** 抽样给检测器（取文件头部若干行） */
    public static List<String> sampleLines(List<String> head) { return head; }
}
