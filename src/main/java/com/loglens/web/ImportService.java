package com.loglens.web;

import com.loglens.log.LogParser;
import com.loglens.log.LogRow;
import com.loglens.log.LogStore;
import com.loglens.log.TimeParse;
import com.loglens.threat.ThreatService;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntConsumer;

/**
 * 异步导入服务（流式）：上传文件以临时文件形式落盘后，本服务以流方式边读边解析，
 * 全程不把文件整体读入内存（byte[] / 巨型 String 均不产生），支持千万行级日志导入。
 *
 * 流程：准备中 -> 解析日志（分批流式解析，按核数并行，字符串去重池压缩堆占用）
 *            -> 威胁分析（复用 ThreatService 全量规则，两阶段进度不变）
 *            -> 完成 / 失败。
 * 进度：解析阶段行数未知（total = -1），前端按“已解析 N 行”展示，
 *       百分比按已读字节 / 总字节估算；威胁分析阶段行数已知，按行数计算。
 */
@Service
public class ImportService {

    /** 每批原始行数 */
    private static final int BATCH_LINES = 5000;
    /** 去重池上限：防止全库唯一 URI 等病态数据把池撑爆（300k 条 ≈ 15MB 封顶） */
    private static final int POOL_MAX = 300_000;

    public static class Job {
        public final long id;
        public volatile String phase = "准备中";
        public volatile int processed = 0;
        public volatile int total = -1;          // -1 = 流式解析中，行数未知
        public volatile long bytesTotal = 0;     // 上传文件总字节（用于解析阶段进度估算）
        public volatile long bytesDone = 0;      // 已读字节
        public volatile boolean done = false;
        public volatile boolean failed = false;
        public volatile String error = "";
        public volatile Map<String, Object> result;
        public final long createdAt = System.currentTimeMillis();

        Job(long id) { this.id = id; }
    }

    private final ConcurrentHashMap<Long, Job> jobs = new ConcurrentHashMap<>();
    private final ExecutorService exec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "loglens-import");
        t.setDaemon(true);
        return t;
    });
    private volatile long runningId = 0;
    private long seq = 0;

    /** 提交导入任务（上传文件已在容器层落为临时文件，这里直接持有流，立即返回，解析在后台进行）。同一时刻仅允许一个任务。 */
    public synchronized Job start(InputStream data, long bytesTotal, Charset charset, ZoneId zonelessDefault,
                                  boolean overwrite, String fileName,
                                  LogStore store, ThreatService threats) {
        if (runningId != 0) {
            Job j = jobs.get(runningId);
            if (j != null && !j.done && !j.failed) {
                throw new IllegalStateException("已有导入任务进行中，请稍候");
            }
        }
        prune();
        long id = ++seq;
        Job job = new Job(id);
        job.bytesTotal = Math.max(0, bytesTotal);
        jobs.put(id, job);
        runningId = id;
        exec.submit(() -> run(job, data, charset, zonelessDefault, overwrite, fileName, store, threats));
        return job;
    }

    public Job job(long id) { return jobs.get(id); }

    /** 只保留最近 10 个已结束任务 */
    private void prune() {
        List<Long> ids = new ArrayList<>(jobs.keySet());
        java.util.Collections.sort(ids);
        while (ids.size() > 10) {
            long old = ids.remove(0);
            Job j = jobs.get(old);
            if (j == null || j.done || j.failed) jobs.remove(old);
            else break;
        }
    }

    /** 计数输入流：统计已读字节，供解析阶段进度估算与导入元数据使用 */
    static final class CountingInputStream extends InputStream {
        private final InputStream in;
        private final AtomicLong count = new AtomicLong();
        CountingInputStream(InputStream in) { this.in = in; }
        @Override public int read() throws IOException { int b = in.read(); if (b >= 0) count.incrementAndGet(); return b; }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0) count.addAndGet(n);
            return n;
        }
        @Override public int available() throws IOException { return in.available(); }
        @Override public void close() throws IOException { in.close(); }
        long count() { return count.get(); }
    }

    /** 字符串去重池：命中则复用同一实例，未命中且池未满则登记。Access 日志字段重复率极高，可大幅压缩堆占用 */
    private static String pool(ConcurrentHashMap<String, String> pool, String s) {
        if (s == null) return s;
        String hit = pool.get(s);
        if (hit != null) return hit;
        if (pool.size() < POOL_MAX) pool.put(s, s);
        return s;
    }

    private void run(Job job, InputStream data, Charset charset, ZoneId zonelessDefault,
                     boolean overwrite, String fileName, LogStore store, ThreatService threats) {
        long startMs = System.currentTimeMillis();
        ExecutorService pool = null;
        try {
            if (overwrite) { store.clear(); threats.clearEvents(); }
            job.phase = "解析日志";
            job.processed = 0;
            job.total = -1;

            CountingInputStream cin = new CountingInputStream(data);
            BufferedReader br = new BufferedReader(new InputStreamReader(cin, charset), 1 << 20);

            // ---- 头部采样（前 400 行）做格式检测；这些行随后作为第一批正常解析，不会丢失 ----
            List<String> head = new ArrayList<>(400);
            for (int i = 0; i < 400; i++) {
                String ln = br.readLine();
                if (ln == null) break;
                head.add(ln);
            }
            LogParser.DetectResult det = LogParser.detect(head);
            String format = det.format;
            // 收集头部全部 #Fields 头（IIS/WebLogic 混合文件各自按自己的头解析；
            // 文件后段的 #Fields 由 parseLine 动态注册，不依赖头部采样）
            List<LogParser.W3CHeader> w3cHeaders = java.util.Collections.synchronizedList(new ArrayList<>());
            for (String l : head) if (l.startsWith("#Fields:")) w3cHeaders.add(LogParser.W3CHeader.parse(l));

            // ---- 并行解析管线：读入线程分批投递，worker 线程解析 + 去重，按提交顺序入库 ----
            int cores = Math.max(1, Runtime.getRuntime().availableProcessors());
            int threads = Math.max(2, Math.min(4, cores));
            pool = Executors.newFixedThreadPool(threads, r -> {
                Thread t = new Thread(r, "loglens-parse");
                t.setDaemon(true);
                return t;
            });
            Semaphore gate = new Semaphore(threads * 3);           // 限制在途批次数，控制内存峰值
            ConcurrentHashMap<String, String> dedup = new ConcurrentHashMap<>();
            AtomicInteger cnt = new AtomicInteger();               // 已解析行数（含跳过行）
            List<LogRow> all = new ArrayList<>();
            java.util.ArrayDeque<Future<List<LogRow>>> pending = new java.util.ArrayDeque<>();
            final String fmtF = format;
            final ZoneId zdef = zonelessDefault;

            submitBatch(pool, gate, job, cin, cnt, dedup, head, fmtF, zdef, w3cHeaders, pending);
            List<String> buf = new ArrayList<>(BATCH_LINES);
            String ln;
            while ((ln = br.readLine()) != null) {
                // 读入线程预注册 #Fields 头：读入顺序先于任何后续数据行，杜绝并行解析时的注册竞态
                if (ln.startsWith("#Fields:")) {
                    try { w3cHeaders.add(LogParser.W3CHeader.parse(ln.trim())); } catch (Exception ignore) {}
                }
                buf.add(ln);
                if (buf.size() >= BATCH_LINES) {
                    submitBatch(pool, gate, job, cin, cnt, dedup, buf, fmtF, zdef, w3cHeaders, pending);
                    buf = new ArrayList<>(BATCH_LINES);
                    drainDone(pending, store, all, false);
                }
            }
            if (!buf.isEmpty()) submitBatch(pool, gate, job, cin, cnt, dedup, buf, fmtF, zdef, w3cHeaders, pending);
            try { br.close(); } catch (Exception ignore) {}

            job.bytesDone = cin.count();
            drainDone(pending, store, all, true);          // 先阻塞收割全部批次，worker 全部结束
            int totalLines = cnt.get();                    // 再取行数，保证统计与入库一致
            job.total = totalLines;
            job.processed = totalLines;
            pool.shutdown();

            // ---- 威胁分析（全量规则，含窗口规则；复用既有两阶段进度） ----
            job.phase = "威胁分析";
            job.processed = 0;
            job.total = all.size();
            IntConsumer prog = v -> job.processed = v;
            threats.analyze(all, store, prog);

            // ---- 结果 ----
            int skipped = totalLines - all.size();
            long ms = System.currentTimeMillis() - startMs;
            String tzNote = "无偏移行按 " + zonelessDefault.getId() + " 解释";
            store.setImportMeta(format, det.hitRate, tzNote, ms, skipped, cin.count(), fileName);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("fileName", fileName);
            out.put("lines", totalLines);
            out.put("parsed", all.size());
            out.put("skipped", skipped);
            out.put("bytes", cin.count());
            out.put("ms", ms);
            out.put("format", format);
            out.put("formatHitRate", det.hitRate);
            out.put("tzNote", tzNote);
            out.put("minTimeStr", TimeParse.fmt(store.minTime()));
            out.put("maxTimeStr", TimeParse.fmt(store.maxTime()));
            out.put("unknownTime", store.unknownTimeCount());
            out.put("threats", threats.eventCount());
            job.result = out;
            job.phase = "完成";
            job.done = true;
        } catch (Exception e) {
            job.failed = true;
            job.error = String.valueOf(e.getMessage());
            job.phase = "失败";
            if (pool != null) pool.shutdownNow();
        } finally {
            runningId = 0;
        }
    }

    /** 投递一批原始行给 worker 解析（有信号量背压，防止在途批次撑爆内存） */
    private void submitBatch(ExecutorService pool, Semaphore gate, Job job, CountingInputStream cin,
                             AtomicInteger cnt, ConcurrentHashMap<String, String> dedup, List<String> lines,
                             String format, ZoneId zdef, List<LogParser.W3CHeader> w3cRefs,
                             java.util.ArrayDeque<Future<List<LogRow>>> pending) throws InterruptedException {
        if (lines.isEmpty()) return;
        gate.acquire();
        Callable<List<LogRow>> task = () -> {
            List<LogRow> out = new ArrayList<>(lines.size());
            try {
                for (String line : lines) {
                    LogRow r = LogParser.parseLine(line, format, zdef, w3cRefs);
                    if (r != null) {
                        r.ip = pool(dedup, r.ip);
                        r.method = pool(dedup, r.method);
                        r.uri = pool(dedup, r.uri);
                        r.referer = pool(dedup, r.referer);
                        r.ua = pool(dedup, r.ua);
                        out.add(r);
                    }
                    int v = cnt.incrementAndGet();
                    if ((v & 8191) == 0) job.processed = v;
                }
                return out;
            } finally {
                gate.release();
            }
        };
        pending.addLast(pool.submit(task));
        job.bytesDone = cin.count();
    }

    /** 按提交顺序收割已完成的批次并入库（blocking=true 时等待全部完成） */
    private void drainDone(java.util.ArrayDeque<Future<List<LogRow>>> pending,
                           LogStore store, List<LogRow> all, boolean blocking) throws Exception {
        while (!pending.isEmpty() && (blocking || pending.peekFirst().isDone())) {
            List<LogRow> rows = pending.pollFirst().get();
            store.appendBatch(rows);
            all.addAll(rows);
        }
    }
}
