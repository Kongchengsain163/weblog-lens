package com.loglens.log;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 审计关键类：整个系统唯一的时间转换入口。
 *
 * 设计目标（可证明无偏移）：
 *  1) 解析只发生一次：原始日志字符串 -> epoch 毫秒(UTC)，此后任何环节不得再改动该值；
 *  2) 日志行自带时区偏移（如 +0800 / Z）时一律以其为准，绝不二次换算；
 *  3) 日志行不带偏移（Tomcat common / IIS W3C 本地时间风格）时，按导入参数 tz 指定的
 *     默认时区解释（缺省 Asia/Shanghai），该假设会随导入结果返回并写入导入摘要；
 *  4) 展示只有一个出口 fmt(t)：固定按 Asia/Shanghai 渲染，前端只回显该字符串，
 *     浏览器时区绝不参与计算，从根本上排除浏览器本地化造成的偏移；
 *  5) 自校验：displayRoundtripMs(t) 把显示字符串按 +08:00 再解析回 epoch，
 *     毫秒位为 0 时必须与原值严格相等（内部一致性断言）。
 */
public final class TimeParse {

    /** 未解析出时间的哨兵值（epoch 有效值恒 >= 1e9 秒量级，不会冲突） */
    public static final long UNKNOWN = 0L;

    /** 无偏移日志行的默认解释时区（用户位于 UTC+8；导入时可通过 tz 参数覆盖） */
    public static final ZoneId DEFAULT_ZONE = ZoneId.of("Asia/Shanghai");

    /** 展示时区固定为 UTC+8（与默认解析时区一致，保证无偏移日志 display==原文字面时间） */
    public static final ZoneId DISPLAY_ZONE = ZoneId.of("Asia/Shanghai");

    private static final DateTimeFormatter FMT_S =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(DISPLAY_ZONE);
    private static final DateTimeFormatter FMT_MS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS").withZone(DISPLAY_ZONE);

    /** 无时区 ISO / 空格风格（按默认时区解释）。T/空格分隔与毫秒由显式分支处理 */
    private static final DateTimeFormatter IN_ISO_LOCAL =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss[.SSSSSS][.SSS][.SS][.S]");
    private static final DateTimeFormatter IN_COMMA_MS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss,SSS");
    private static final DateTimeFormatter IN_CLF =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z").withLocale(java.util.Locale.ENGLISH);
    private static final DateTimeFormatter IN_CLF_NOZONE =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss").withLocale(java.util.Locale.ENGLISH);

    /** CLF 月名风格：15/Dec/2026:10:00:00 [+0800]（中括号可能被剥离，也可能未剥离） */
    private static final Pattern P_CLF = Pattern.compile(
            "^\\d{1,2}/[A-Za-z]{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2}(?:\\s+[+-]\\d{4})?$");
    /** 纯数字 epoch */
    private static final Pattern P_EPOCH = Pattern.compile("^\\d{10}|\\d{13}$");
    /** 年首两位数字的判定 */
    private static final Pattern P_Y4 = Pattern.compile("^\\d{4}-");

    private TimeParse() {}

    /**
     * 主入口：原始时间字段 -> epoch 毫秒。返回 UNKNOWN(0) 表示该行无有效时间。
     * 线程安全（仅使用不可变 formatter / 正则）。
     */
    public static long parse(String raw) {
        return parse(raw, DEFAULT_ZONE);
    }

    public static long parse(String raw, ZoneId zonelessDefault) {
        if (raw == null) return UNKNOWN;
        String s = raw.trim();
        if (s.isEmpty()) return UNKNOWN;
        if (s.length() >= 2 && s.charAt(0) == '[' && s.charAt(s.length() - 1) == ']') {
            s = s.substring(1, s.length() - 1).trim();
        }
        try {
            // ---- CLF 月名风格 ----
            if (P_CLF.matcher(s).matches()) {
                int sp = s.lastIndexOf(' ');
                if (sp > 0 && s.length() - sp == 6) { // 尾部带 +0800 偏移
                    return Instant.from(IN_CLF.parse(s)).toEpochMilli();
                }
                return LocalDateTime.parse(s, IN_CLF_NOZONE)
                        .atZone(zonelessDefault).toInstant().toEpochMilli();
            }
            // ---- ISO / 空格数字风格：2026-12-15[T| ]10:00:00[.SSS][Z|+08:00|+0800] ----
            if (P_Y4.matcher(s).lookingAt()) {
                // 1) ISO T 分隔 + 时区后缀（Z / ±HH:MM / ±HHMM）
                if (s.length() > 11 && s.charAt(10) == 'T' && hasZoneSuffix(s)) {
                    return Instant.from(OffsetDateTime.parse(s)).toEpochMilli();
                }
                // 2) 尾部空格 + 数字偏移（允许毫秒在前）：2026-12-14 08:00:00[.SSS] +0800
                int lastSp = s.lastIndexOf(' ');
                if (lastSp > 10) {
                    String tail = s.substring(lastSp + 1).trim();
                    if (tail.matches("[+-]\\d{2}:?\\d{2}")) {
                        String main = s.substring(0, lastSp).replace('T', ' ');
                        LocalDateTime ldt = LocalDateTime.parse(main, IN_ISO_LOCAL);
                        String zo = tail.charAt(2) == ':' ? tail
                                : tail.charAt(0) + tail.substring(1, 3) + ":" + tail.substring(3);
                        return ldt.atOffset(ZoneOffset.of(zo)).toInstant().toEpochMilli();
                    }
                }
                // 3) logback 毫秒逗号风格：2026-12-15 10:00:00,500
                if (s.length() > 19 && s.charAt(19) == ',') {
                    return LocalDateTime.parse(s.replace('T', ' '), IN_COMMA_MS)
                            .atZone(zonelessDefault).toInstant().toEpochMilli();
                }
                // 4) 无偏移：T 或空格分隔，按默认时区解释
                String t = (s.length() > 11 && s.charAt(10) == 'T') ? s.replace('T', ' ') : s;
                return LocalDateTime.parse(t, IN_ISO_LOCAL)
                        .atZone(zonelessDefault).toInstant().toEpochMilli();
            }
            // ---- 纯数字 epoch（10位秒 / 13位毫秒）----
            if (P_EPOCH.matcher(s).matches()) {
                long v = Long.parseLong(s);
                if (s.length() == 10) {           // 秒
                    if (v >= 100_000_000L && v <= 4_000_000_000L) return v * 1000L;
                } else {                          // 毫秒
                    if (v >= 100_000_000_000L && v <= 4_000_000_000_000L) return v;
                }
            }
        } catch (Exception ignore) {
            // 落到 UNKNOWN
        }
        return UNKNOWN;
    }

    private static boolean hasZoneSuffix(String s) {
        if (s.endsWith("Z")) return true;
        int i = s.lastIndexOf('+');
        if (i < 0) i = s.lastIndexOf('-');
        if (i <= 10) return false;
        String tail = s.substring(i + 1);
        return tail.matches("\\d{2}:?\\d{2}");
    }

    /**
     * 唯一展示出口：epoch 毫秒 -> "yyyy-MM-dd HH:mm:ss[.SSS]"（固定 Asia/Shanghai）。
     * 毫秒为 0 时省略毫秒（与 CLF 秒级精度对齐，避免误导）。
     */
    public static String fmt(long t) {
        if (t <= UNKNOWN) return "";
        return (t % 1000L == 0L) ? FMT_S.format(Instant.ofEpochMilli(t))
                                 : FMT_MS.format(Instant.ofEpochMilli(t));
    }

    /**
     * 自校验：把显示字符串按 +08:00 解析回 epoch。
     * 秒级时间（毫秒位为 0）时必须严格相等；毫秒级时间允许显示截断到毫秒本身（相等）。
     * 返回解析结果与原值的差（应恒为 0）。
     */
    public static long displayRoundtripDeltaMs(long t) {
        if (t <= UNKNOWN) return 0L;
        String shown = fmt(t);
        // 构造 "yyyy-MM-ddTHH:mm:ss[.SSS]+08:00" 再解析回 epoch
        StringBuilder sb = new StringBuilder(shown.replace(' ', 'T'));
        sb.append(t % 1000L == 0L ? ".000" : "").append("+08:00");
        try {
            long back = Instant.from(OffsetDateTime.parse(sb.toString())).toEpochMilli();
            return back - t;
        } catch (Exception e) {
            return Long.MIN_VALUE; // 往返失败（不应发生）
        }
    }
}
