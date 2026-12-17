package com.loglens.web;

import com.loglens.log.LogRow;
import com.loglens.log.LogStore;
import com.loglens.log.TimeParse;
import com.loglens.log.Trend;
import com.loglens.threat.ThreatEvent;
import com.loglens.threat.ThreatService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.Charset;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 全部 REST 接口。
 * 时间契约：所有出参同时给出 t(epoch 毫秒) 与 time(服务端按 Asia/Shanghai 渲染的字符串)，
 * 前端只回显 time 字符串，杜绝浏览器时区二次换算。
 */
@RestController
@RequestMapping({"/api", ""})
public class ApiController {

    private final LogStore store;
    private final ThreatService threats;
    private final ImportService imports;

    public ApiController(LogStore store, ThreatService threats, ImportService imports) {
        this.store = store;
        this.threats = threats;
        this.imports = imports;
    }

    // ---------------------------------------------------------------- 概览

    @GetMapping({"/data/summary", "/summary"})
    public Map<String, Object> summary() {
        Map<String, Object> m = store.summary();
        m.put("threats", threats.eventCount());
        return m;
    }

    @GetMapping("/filter-options")
    public Map<String, Object> filterOptions() {
        return store.filterOptions();
    }

    /** 日志趋势（自适应粒度：长跨度按天，短跨度按小时/5分钟），桶按时间升序 */
    @GetMapping("/data/histogram")
    public Map<String, Object> histogram() {
        long min = store.minTime(), max = store.maxTime();
        long size = Trend.choose(min, max);
        LinkedHashMap<Long, Long> buckets = (min > 0) ? store.buckets(size) : new LinkedHashMap<>();
        return trendOut(size, buckets);
    }

    /** 访问路径 TOP10：全量日志按 URI 路径（去查询串）聚合访问次数，按次数降序 */
    @GetMapping("/data/paths")
    public Map<String, Object> topPaths(@RequestParam(defaultValue = "10") int top) {
        if (top < 1) top = 1;
        if (top > 50) top = 50;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("list", store.topPaths(top));
        return out;
    }

    /** 威胁趋势（自适应粒度，同日志趋势口径） */
    @GetMapping("/threat/trend")
    public Map<String, Object> threatTrend() {
        List<ThreatEvent> evs = threats.allEvents();
        long min = Long.MAX_VALUE, max = 0;
        for (ThreatEvent ev : evs) {
            if (ev.t <= TimeParse.UNKNOWN) continue;
            if (ev.t < min) min = ev.t;
            if (ev.t > max) max = ev.t;
        }
        long size = Trend.choose(min, max);
        java.util.TreeMap<Long, Long> sorted = new java.util.TreeMap<>();
        for (ThreatEvent ev : evs) {
            if (ev.t <= TimeParse.UNKNOWN) continue;
            sorted.merge(Trend.floor(ev.t, size), 1L, Long::sum);
        }
        return trendOut(size, new LinkedHashMap<>(sorted));
    }

    /** 桶补零填充后输出（空桶补 0，折线连续） */
    private static Map<String, Object> trendOut(long size, LinkedHashMap<Long, Long> raw) {
        long min = Long.MAX_VALUE, max = 0;
        for (Long t : raw.keySet()) {
            if (t < min) min = t;
            if (t > max) max = t;
        }
        List<Map<String, Object>> list = new ArrayList<>();
        if (min != Long.MAX_VALUE) {
            long b = Trend.floor(min, size);
            int guard = 0;
            while (b <= max && guard++ < 5000) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("t", b);
                m.put("time", TimeParse.fmt(b));
                m.put("label", Trend.label(b, size));
                m.put("count", raw.getOrDefault(b, 0L));
                list.add(m);
                b = Trend.next(b, size);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("unit", Trend.unitName(size));
        out.put("buckets", list);
        return out;
    }

    // ---------------------------------------------------------------- 检索

    @GetMapping("/search")
    public Map<String, Object> search(
            @RequestParam(required = false) Long timeFrom,
            @RequestParam(required = false) Long timeTo,
            @RequestParam(required = false) String ip,
            @RequestParam(required = false) String excludeIp,
            @RequestParam(required = false) String method,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer statusMin,
            @RequestParam(required = false) Integer statusMax,
            @RequestParam(required = false) Long sizeMin,
            @RequestParam(required = false) Long sizeMax,
            @RequestParam(required = false) String uri,
            @RequestParam(required = false) String ua,
            @RequestParam(defaultValue = "desc") String order,
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "10000") int pageSize) {
        long from = timeFrom == null ? 0 : timeFrom;
        long to = timeTo == null ? 0 : timeTo;
        final boolean asc = "asc".equalsIgnoreCase(order == null ? "" : order.trim());
        final Set<Object> ipRules = ThreatService.IpUtil.parseExpr(ip);
        final Set<Object> exRules = ThreatService.IpUtil.parseExpr(excludeIp);
        final Set<String> methods = splitSet(method);
        final IntMatcher statuses = parseIntMatcher(status, statusMin, statusMax);
        final Long sMin = sizeMin, sMax = sizeMax;
        final String uriKw = uri == null ? "" : uri.trim().toLowerCase();
        final String uaKw = ua == null ? "" : ua.trim().toLowerCase();
        if (pageSize < 1) pageSize = 1;
        if (pageSize > 20000) pageSize = 20000;
        if (page < 1) page = 1;

        long t0 = System.currentTimeMillis();
        List<LogRow> hits = store.filter(r -> {
            if (from > 0 && r.t < from) return false;
            if (to > 0 && r.t > to) return false;
            if (!ipRules.isEmpty() && !ThreatService.IpUtil.matchAny(r.ip, ipRules)) return false;
            if (!exRules.isEmpty() && ThreatService.IpUtil.matchAny(r.ip, exRules)) return false;
            if (!methods.isEmpty() && !methods.contains(r.method)) return false;
            if (!statuses.matches(r.status)) return false;
            if (sMin != null && r.bytes < sMin) return false;
            if (sMax != null && r.bytes > sMax) return false;
            if (!uriKw.isEmpty() && (r.uri == null || !r.uri.toLowerCase().contains(uriKw))) return false;
            if (!uaKw.isEmpty() && (r.ua == null || !r.ua.toLowerCase().contains(uaKw))) return false;
            return true;
        }, false);
        // 显式排序：asc=时间正序（最早在前），其余=时间倒序（最新在前）；文件内顺序不保证时序，故不依赖导入顺序
        if (asc) hits.sort((a, b) -> Long.compare(a.t, b.t));
        else hits.sort((a, b) -> Long.compare(b.t, a.t));

        int total = hits.size();
        int fromIdx = Math.min((page - 1) * pageSize, total);
        int toIdx = Math.min(fromIdx + pageSize, total);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = fromIdx; i < toIdx; i++) rows.add(rowOut(hits.get(i)));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", total);
        out.put("page", page);
        out.put("pageSize", pageSize);
        out.put("tookMs", System.currentTimeMillis() - t0);
        out.put("rows", rows);
        return out;
    }

    private static Map<String, Object> rowOut(LogRow r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("t", r.t);
        m.put("time", TimeParse.fmt(r.t));   // 服务端唯一渲染出口
        m.put("ip", r.ip);
        m.put("method", r.method);
        m.put("uri", r.uri);
        m.put("status", r.status);
        m.put("bytes", r.bytes);
        m.put("referer", r.referer);
        m.put("ua", r.ua);
        return m;
    }

    // ---------------------------------------------------------------- 威胁

    @GetMapping("/threat/events")
    public Map<String, Object> threatEvents(
            @RequestParam(required = false) String type,
            @RequestParam(required = false) String level,
            @RequestParam(required = false) String ip,
            @RequestParam(required = false) String method,
            @RequestParam(required = false) Integer status,
            @RequestParam(required = false) Long timeFrom,
            @RequestParam(required = false) Long timeTo,
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "1000") int pageSize) {
        final Set<Object> ipRules = ThreatService.IpUtil.parseExpr(ip);
        long from = timeFrom == null ? 0 : timeFrom;
        long to = timeTo == null ? 0 : timeTo;
        if (pageSize < 1) pageSize = 1;
        if (pageSize > 5000) pageSize = 5000;
        if (page < 1) page = 1;

        long t0 = System.currentTimeMillis();
        List<ThreatEvent> hits = threats.filterEvents(type, level, method, ipRules, status, from, to, true);
        int total = hits.size();
        int fromIdx = Math.min((page - 1) * pageSize, total);
        int toIdx = Math.min(fromIdx + pageSize, total);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = fromIdx; i < toIdx; i++) {
            ThreatEvent ev = hits.get(i);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("t", ev.t);
            m.put("time", TimeParse.fmt(ev.t));
            m.put("type", ev.type);
            m.put("level", ev.level);
            m.put("ip", ev.ip);
            m.put("method", ev.method);
            m.put("uri", ev.uri);
            m.put("status", ev.status);
            m.put("ua", ev.ua);
            m.put("detail", ev.detail);
            rows.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", total);
        out.put("page", page);
        out.put("pageSize", pageSize);
        out.put("tookMs", System.currentTimeMillis() - t0);
        out.put("rows", rows);
        return out;
    }

    @GetMapping("/threat/overview")
    public Map<String, Object> threatOverview() {
        return threats.overview();
    }

    // ---------------------------------------------------------------- 导入（异步任务）

    /** 提交导入任务：立即返回 jobId，进度经 /api/import/progress 轮询 */
    @PostMapping({"/import/upload", "/import"})
    public ResponseEntity<?> upload(@RequestParam("file") MultipartFile file,
                                    @RequestParam(defaultValue = "utf-8") String encoding,
                                    @RequestParam(defaultValue = "true") boolean overwrite,
                                    @RequestParam(required = false) String tz) {
        if (file == null || file.isEmpty()) {
            return bad("未收到文件");
        }
        Charset charset;
        try { charset = Charset.forName(encoding.trim()); }
        catch (Exception e) { return bad("不支持的编码: " + encoding); }

        ZoneId zonelessDefault = TimeParse.DEFAULT_ZONE;
        if (tz != null && !tz.trim().isEmpty()) {
            try {
                String v = tz.trim();
                zonelessDefault = v.startsWith("+") || v.startsWith("-")
                        ? ZoneId.of("GMT" + v) : ZoneId.of(v);
            } catch (Exception e) { return bad("无效时区: " + tz); }
        }

        // 流式导入：直接把 multipart 临时文件的输入流交给后台任务，
        // 全程不把文件整体读入堆内存（byte[] / 巨型 String 均不产生），支持千万行级日志
        long bytesTotal;
        try { bytesTotal = file.getSize(); } catch (Exception e) { bytesTotal = -1L; }

        try {
            ImportService.Job job = imports.start(file.getInputStream(), bytesTotal, charset,
                    zonelessDefault, overwrite, file.getOriginalFilename(), store, threats);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("jobId", job.id);
            return ResponseEntity.ok(out);
        } catch (Exception e) {
            return bad(e.getMessage());
        }
    }

    /** 导入进度轮询：phase/processed/total/percent，结束时带 result 或 error */
    @GetMapping("/import/progress")
    public ResponseEntity<?> importProgress(@RequestParam long jobId) {
        ImportService.Job job = imports.job(jobId);
        if (job == null) return bad("任务不存在: " + jobId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("phase", job.phase);
        out.put("processed", job.processed);
        out.put("total", job.total);
        // 解析阶段行数未知（total=-1）时，按已读字节 / 总字节估算进度；威胁分析阶段按行数计算
        long pct;
        if (job.done) pct = 100;
        else if (job.total > 0) pct = Math.min(99L, job.processed * 100L / job.total);
        else if (job.bytesTotal > 0) pct = Math.min(99L, job.bytesDone * 100L / job.bytesTotal);
        else pct = 0;
        out.put("percent", (int) pct);
        out.put("done", job.done);
        out.put("failed", job.failed);
        if (job.failed) out.put("error", job.error);
        if (job.done) out.put("result", job.result);
        return ResponseEntity.ok(out);
    }

    // ---------------------------------------------------------------- misc

    private static Set<String> splitSet(String s) {
        Set<String> out = new java.util.HashSet<>();
        if (s == null || s.trim().isEmpty()) return out;
        for (String p : s.split("[,，\\s]+")) if (!p.trim().isEmpty()) out.add(p.trim());
        return out;
    }

    /** 状态码匹配器：支持精确值（200,404）与区间（400-499），另可选 min/max 上下限 */
    private static final class IntMatcher {
        final Set<Integer> exact = new java.util.HashSet<>();
        final List<int[]> ranges = new ArrayList<>();
        final Integer min, max;
        IntMatcher(Integer min, Integer max) { this.min = min; this.max = max; }
        boolean matches(int v) {
            if (min == null && max == null && exact.isEmpty() && ranges.isEmpty()) return true; // 无条件=全部放行
            if (min != null && v < min) return false;
            if (max != null && v > max) return false;
            if (exact.contains(v)) return true;
            for (int[] r : ranges) if (v >= r[0] && v <= r[1]) return true;
            return false;
        }
    }

    private static IntMatcher parseIntMatcher(String s, Integer min, Integer max) {
        IntMatcher m = new IntMatcher(min, max);
        if (s == null || s.trim().isEmpty() && min == null && max == null) return m;
        if (s != null) {
            for (String p : s.split("[,，\\s]+")) {
                p = p.trim();
                if (p.isEmpty()) continue;
                int dash = p.indexOf('-');
                if (dash > 0 && dash < p.length() - 1 && p.charAt(0) != '-') {
                    try {
                        int a = Integer.parseInt(p.substring(0, dash).trim());
                        int b = Integer.parseInt(p.substring(dash + 1).trim());
                        if (a > b) { int tmp = a; a = b; b = tmp; }
                        m.ranges.add(new int[]{a, b});
                    } catch (Exception ignore) {}
                } else {
                    try { m.exact.add(Integer.parseInt(p.replace("+", ""))); } catch (Exception ignore) {}
                }
            }
        }
        return m;
    }

    private static ResponseEntity<Map<String, Object>> bad(String msg) {
        Map<String, Object> m = new HashMap<>();
        m.put("ok", false);
        m.put("error", msg);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(m);
    }
}
