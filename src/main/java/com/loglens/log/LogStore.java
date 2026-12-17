package com.loglens.log;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * 内存日志库：行数组 + 全量并行过滤检索。
 * t（epoch 毫秒）在导入时由 TimeParse 唯一生成，此后只读。
 */
@Component
public class LogStore {

    private final List<LogRow> rows = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, Long> methodCount = new ConcurrentHashMap<>();
    private final Map<String, Long> statusCount = new ConcurrentHashMap<>();
    private final Map<String, Long> ipCount = new ConcurrentHashMap<>();
    private final Map<String, Long> pathCount = new ConcurrentHashMap<>();

    // 导入元数据
    private volatile String detectedFormat = "";
    private volatile int detectHitRate = 0;
    private volatile String importTzNote = "";
    private volatile long importAt = 0;
    private volatile long importMs = 0;
    private volatile int skippedLines = 0;
    private volatile long totalBytesRead = 0;
    private volatile String importedFileName = "";

    public void clear() {
        rows.clear(); methodCount.clear(); statusCount.clear(); ipCount.clear(); pathCount.clear();
        detectedFormat = ""; detectHitRate = 0; importTzNote = "";
        importAt = 0; importMs = 0; skippedLines = 0; totalBytesRead = 0; importedFileName = "";
    }

    public void appendBatch(List<LogRow> batch) {
        for (LogRow r : batch) {
            if (r == null) continue;
            rows.add(r);
            methodCount.merge(r.method, 1L, Long::sum);
            statusCount.merge(String.valueOf(r.status), 1L, Long::sum);
            ipCount.merge(r.ip, 1L, Long::sum);
            String p = pathOf(r.uri);
            if (!p.isEmpty()) pathCount.merge(p, 1L, Long::sum);
        }
    }

    // ---------------------------------------------------------------- 查询

    public List<LogRow> filter(Predicate<LogRow> p, boolean sortDesc) {
        List<LogRow> out;
        List<LogRow> snapshot = new ArrayList<>(rows);
        java.util.stream.Stream<LogRow> st = (snapshot.size() > 20_000)
                ? snapshot.parallelStream() : snapshot.stream();
        out = st.filter(p).collect(Collectors.toList());
        if (sortDesc) out.sort((a, b) -> Long.compare(b.t, a.t));
        return out;
    }

    public int size() { return rows.size(); }

    public long minTime() {
        long m = Long.MAX_VALUE;
        synchronized (rows) {
            for (LogRow r : rows) if (r.t > TimeParse.UNKNOWN && r.t < m) m = r.t;
        }
        return m == Long.MAX_VALUE ? 0 : m;
    }

    public long maxTime() {
        long m = 0;
        synchronized (rows) {
            for (LogRow r : rows) if (r.t > m) m = r.t;
        }
        return m;
    }

    public long unknownTimeCount() {
        long c = 0;
        synchronized (rows) {
            for (LogRow r : rows) if (r.t == TimeParse.UNKNOWN) c++;
        }
        return c;
    }

    public LogRow rowAt(int i) { return rows.get(i); }

    public List<LogRow> snapshot() { return new ArrayList<>(rows); }

    // ---------------------------------------------------------------- 元数据

    public Map<String, Object> summary() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("total", rows.size());
        m.put("minTime", minTime());
        m.put("maxTime", maxTime());
        m.put("minTimeStr", TimeParse.fmt(minTime()));
        m.put("maxTimeStr", TimeParse.fmt(maxTime()));
        m.put("unknownTime", unknownTimeCount());
        m.put("format", detectedFormat);
        m.put("formatHitRate", detectHitRate);
        m.put("tzNote", importTzNote);
        m.put("importAt", importAt);
        m.put("importAtStr", TimeParse.fmt(importAt));
        m.put("importMs", importMs);
        m.put("skipped", skippedLines);
        m.put("bytesRead", totalBytesRead);
        m.put("fileName", importedFileName);
        return m;
    }

    public Map<String, Object> filterOptions() {
        Map<String, Object> m = new LinkedHashMap<>();
        List<Map.Entry<String, Long>> topMethods = new ArrayList<>(methodCount.entrySet());
        topMethods.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        List<String> methods = new ArrayList<>();
        for (int i = 0; i < Math.min(topMethods.size(), 80); i++) methods.add(topMethods.get(i).getKey());
        m.put("methods", methods);
        m.put("methodTotal", methodCount.size());
        List<String> statuses = new ArrayList<>(statusCount.keySet());
        statuses.sort(Comparator.comparingInt(s -> parseIntSafe(s)));
        m.put("statuses", statuses);
        List<Map.Entry<String, Long>> topIps = new ArrayList<>(ipCount.entrySet());
        topIps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        List<String> ips = new ArrayList<>();
        for (int i = 0; i < Math.min(topIps.size(), 100); i++) ips.add(topIps.get(i).getKey());
        m.put("topIps", ips);
        return m;
    }

    private static int parseIntSafe(String s) {
        try { return Integer.parseInt(s); } catch (Exception e) { return 999999; }
    }

    // ---------------------------------------------------------------- setters/getters

    public void setImportMeta(String format, int hitRate, String tzNote, long importMs,
                              int skipped, long bytesRead, String fileName) {
        this.detectedFormat = format; this.detectHitRate = hitRate; this.importTzNote = tzNote;
        this.importMs = importMs; this.importAt = System.currentTimeMillis();
        this.skippedLines = skipped; this.totalBytesRead = bytesRead; this.importedFileName = fileName;
    }

    /** 按指定桶大小聚合全量日志计数（趋势图用，桶按时间升序） */
    public LinkedHashMap<Long, Long> buckets(long size) {
        java.util.TreeMap<Long, Long> sorted = new java.util.TreeMap<>();
        synchronized (rows) {
            for (LogRow r : rows) {
                if (r.t == TimeParse.UNKNOWN) continue;
                sorted.merge(Trend.floor(r.t, size), 1L, Long::sum);
            }
        }
        return new LinkedHashMap<>(sorted);
    }

    public Map<String, Long> ipCounts() { return new HashMap<>(ipCount); }

    /** URI -> 访问路径（去掉 ? 查询串；无有效路径返回 ""） */
    public static String pathOf(String uri) {
        if (uri == null) return "";
        String u = uri.trim();
        if (u.isEmpty()) return "";
        int q = u.indexOf('?');
        return q >= 0 ? u.substring(0, q) : u;
    }

    /** 访问次数最多的前 n 个路径（全量日志聚合，按次数降序） */
    public List<Map<String, Object>> topPaths(int n) {
        List<Map.Entry<String, Long>> es = new ArrayList<>(pathCount.entrySet());
        es.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < Math.min(es.size(), Math.max(1, n)); i++) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("path", es.get(i).getKey());
            m.put("count", es.get(i).getValue());
            out.add(m);
        }
        return out;
    }
}
