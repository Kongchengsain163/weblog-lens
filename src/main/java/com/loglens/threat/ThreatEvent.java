package com.loglens.threat;

/** 威胁事件（type 为精确字符串，筛选时用 equals 匹配，绝不用 contains） */
public final class ThreatEvent {
    public long t;            // epoch millis，直接取自命中行的 LogRow.t，不重新计算
    public String type;       // 精确类型名
    public String level;      // 高危/中危/低危
    public String ip;
    public String method;
    public String uri;
    public int status;
    public String ua;
    public String detail;

    public ThreatEvent(long t, String type, String level, String ip, String method,
                       String uri, int status, String ua, String detail) {
        this.t = t; this.type = type; this.level = level; this.ip = ip; this.method = method;
        this.uri = uri; this.status = status; this.ua = ua; this.detail = detail;
    }
}
