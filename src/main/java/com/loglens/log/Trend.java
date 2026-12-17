package com.loglens.log;

import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * 趋势图自适应时间桶工具（态势总览日志趋势 / 威胁趋势共用）。
 *
 * 粒度选择（按日志/事件时间跨度，桶边界一律对齐 UTC+8）：
 *   跨度 <= 3 小时   -> 5 分钟桶
 *   跨度 <= 48 小时  -> 小时桶
 *   跨度 <= 2.5 年   -> 天桶
 *   更长             -> 月桶
 * Asia/Shanghai 无夏令时，小时/分钟桶可直接按 epoch 取整；天/月桶按 +8 时区对齐。
 */
public final class Trend {

    /** 月桶哨兵值（无法用固定毫秒表达，取 0） */
    public static final long MONTH = 0L;
    public static final long DAY = 86400000L;
    public static final long HOUR = 3600000L;
    public static final long MIN5 = 5 * 60000L;

    private static final ZoneId Z = TimeParse.DISPLAY_ZONE;
    private static final DateTimeFormatter F_DAY  = DateTimeFormatter.ofPattern("MM-dd").withZone(Z);
    private static final DateTimeFormatter F_HOUR = DateTimeFormatter.ofPattern("MM-dd HH:00").withZone(Z);
    private static final DateTimeFormatter F_MIN  = DateTimeFormatter.ofPattern("HH:mm").withZone(Z);
    private static final DateTimeFormatter F_MON  = DateTimeFormatter.ofPattern("yyyy-MM").withZone(Z);

    private Trend() {}

    /** 返回桶大小（毫秒）；MONTH(0) 表示月桶 */
    public static long choose(long minT, long maxT) {
        if (minT <= TimeParse.UNKNOWN || maxT <= TimeParse.UNKNOWN || maxT < minT) return HOUR;
        long span = maxT - minT;
        if (span <= 3 * HOUR)        return MIN5;
        if (span <= 48 * HOUR)       return HOUR;
        if (span <= 915L * DAY)      return DAY;    // 约 2.5 年内按天
        return MONTH;
    }

    /** 桶起始时刻对齐 */
    public static long floor(long t, long size) {
        if (t <= TimeParse.UNKNOWN) return 0L;
        if (size == MONTH) {
            return YearMonth.from(Instant.ofEpochMilli(t).atZone(Z))
                    .atDay(1).atStartOfDay(Z).toInstant().toEpochMilli();
        }
        if (size == DAY) {
            return Instant.ofEpochMilli(t).atZone(Z).toLocalDate()
                    .atStartOfDay(Z).toInstant().toEpochMilli();
        }
        return (t / size) * size;
    }

    /** 下一个桶起始时刻 */
    public static long next(long bucketStart, long size) {
        if (size == MONTH) {
            return YearMonth.from(Instant.ofEpochMilli(bucketStart).atZone(Z))
                    .plusMonths(1).atDay(1).atStartOfDay(Z).toInstant().toEpochMilli();
        }
        return bucketStart + size;
    }

    /** 图表横轴短标签 */
    public static String label(long t, long size) {
        if (t <= TimeParse.UNKNOWN) return "";
        Instant i = Instant.ofEpochMilli(t);
        if (size == MONTH) return F_MON.format(i);
        if (size == DAY)   return F_DAY.format(i);
        if (size == HOUR)  return F_HOUR.format(i);
        return F_MIN.format(i);
    }

    /** 粒度中文名（前端展示“按天 / 按小时 / 按5分钟 / 按月”） */
    public static String unitName(long size) {
        if (size == MONTH) return "月";
        if (size == DAY)   return "天";
        if (size == HOUR)  return "小时";
        return "5分钟";
    }

    /** 桶数上限保护（异常超长时间范围时避免生成过多桶） */
    public static boolean tooManyBuckets(long minT, long maxT, long size, int limit) {
        long b = floor(minT, size);
        int n = 0;
        while (b <= floor(maxT, size) && n < limit + 10) { b = next(b, size); n++; }
        return n > limit;
    }
}
