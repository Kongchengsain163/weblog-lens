package com.loglens.log;

/** 一条规范化访问日志（t 为 UTC epoch 毫秒，全链路唯一时间源） */
public final class LogRow {
    public long t;            // epoch millis (UTC) —— 0 表示无有效时间
    public String ip;
    public String method;
    public String uri;
    public int status;
    public long bytes;
    public String referer;
    public String ua;

    public LogRow(long t, String ip, String method, String uri, int status, long bytes,
                  String referer, String ua) {
        this.t = t; this.ip = ip; this.method = method; this.uri = uri;
        this.status = status; this.bytes = bytes; this.referer = referer; this.ua = ua;
    }
}
