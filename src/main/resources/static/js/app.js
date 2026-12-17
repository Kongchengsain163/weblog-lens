/* LogLens 前端逻辑
 * 时间契约：
 *  1) 所有列表时间列直接回显服务端 time 字符串（服务端固定按 UTC+8 渲染），浏览器时区不参与任何换算；
 *  2) 筛选时间输入按 UTC+8 解析为 epoch 毫秒，与服务端渲染口径一致；
 *  3) 每行 t(epoch ms) 写入 title，便于审计核对。
 */
"use strict";

const $ = (s) => document.querySelector(s);
const API = "";

let sState = { page: 1, pageSize: 10000, total: 0 };   // 日志回溯固定 10000 条/页
let tState = { page: 1, pageSize: 1000, total: 0 };    // 威胁列表 1000 条/页
let sToken = 0, tToken = 0;
let charts = {};

/* ---------------- 基础 ---------------- */
function toast(msg, err) {
  const box = $("#toastBox");
  const el = document.createElement("div");
  el.className = "toast" + (err ? " err" : "");
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}
function fmtBytes(n) {
  if (!n || n <= 0) return "-";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : 1) + " " + u[i];
}
/* HTTP 状态码标准短语（详情面板展示，纯英文） */
const STATUS_PHRASES = {
  200:"OK",201:"Created",202:"Accepted",204:"No Content",206:"Partial Content",
  301:"Moved Permanently",302:"Found",303:"See Other",304:"Not Modified",
  307:"Temporary Redirect",308:"Permanent Redirect",
  400:"Bad Request",401:"Unauthorized",402:"Payment Required",403:"Forbidden",404:"Not Found",
  405:"Method Not Allowed",406:"Not Acceptable",408:"Request Timeout",409:"Conflict",
  410:"Gone",411:"Length Required",412:"Precondition Failed",413:"Payload Too Large",
  414:"URI Too Long",415:"Unsupported Media Type",416:"Range Not Satisfiable",
  429:"Too Many Requests",444:"No Response",499:"Client Closed Request",
  500:"Internal Server Error",501:"Not Implemented",502:"Bad Gateway",
  503:"Service Unavailable",504:"Gateway Timeout",505:"HTTP Version Not Supported"
};
function statusPhrase(s) {
  s = parseInt(s, 10);
  if (isNaN(s)) return "-";
  return s + " " + (STATUS_PHRASES[s] || "").trim();
}
/* 包大小输入 -> 字节数；null=未填；NaN=格式非法 */
function parseSizeBytes(v) {
  if (v == null) return null;
  const t = v.trim();
  if (!t) return null;
  const m = /^(\d+(?:\.\d+)?)\s*(b|kb|k|mb|m|gb|g)?$/i.exec(t);
  if (!m) return NaN;
  const mult = { b:1, k:1024, kb:1024, m:1048576, mb:1048576, g:1073741824, gb:1073741824 }[(m[2]||"b").toLowerCase()];
  return Math.round(parseFloat(m[1]) * mult);
}
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g,
      c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
/* datetime-local 值按 UTC+8 解析为 epoch ms（与服务端渲染口径一致） */
function tz8ToEpoch(v) {
  if (!v) return 0;
  const s = v.length === 16 ? v + ":00" : v;
  return Date.parse(s + "+08:00") || 0;
}
function epochToTz8(ms) {
  if (!ms) return "";
  const d = new Date(ms + 8 * 3600 * 1000);
  return d.toISOString().slice(0, 16);
}
async function getJSON(url) {
  const r = await fetch(API + url);
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}
const sleep = (ms) => new Promise(res => setTimeout(res, ms));
/* 按钮 loading：spinner + 禁用，结束后恢复原文案 */
function setBtnLoading(btn, on, loadingText) {
  if (on) {
    if (!btn.dataset.label) btn.dataset.label = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spin"></span>' + loadingText;
  } else {
    btn.disabled = false;
    if (btn.dataset.label) btn.innerHTML = btn.dataset.label;
  }
}
function postXhr(url, form, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", API + url);
    xhr.upload.onprogress = e => { if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total); };
    xhr.onload = () => {
      let j = {};
      try { j = JSON.parse(xhr.responseText); } catch (e) {}
      if (xhr.status >= 200 && xhr.status < 300) resolve(j);
      else reject(new Error(j.error || ("HTTP " + xhr.status)));
    };
    xhr.onerror = () => reject(new Error("网络错误"));
    xhr.send(form);
  });
}

/* ---------------- 页签 ---------------- */
document.querySelectorAll("#mainTabs .tab").forEach(el => {
  el.addEventListener("click", () => {
    document.querySelectorAll("#mainTabs .tab").forEach(x => x.classList.remove("active"));
    document.querySelectorAll(".tabpanel").forEach(x => x.classList.remove("active"));
    el.classList.add("active");
    $("#tab-" + el.dataset.tab).classList.add("active");
    if (el.dataset.tab === "overview") initOverview();
    if (el.dataset.tab === "threat") { initThreatTab(); doThreat(); }   // 威胁列表自动加载
  });
});

/* ---------------- 主题（仅图标） ---------------- */
$("#themeBtn").addEventListener("click", () => {
  const h = document.documentElement;
  const cur = h.getAttribute("data-bs-theme") === "light" ? "dark" : "light";
  h.setAttribute("data-bs-theme", cur);
  refreshChartTheme();
});

function chartTheme() {
  const light = document.documentElement.getAttribute("data-bs-theme") === "light";
  return {
    txt: light ? "#16304f" : "#d7e2f5",
    line: light ? "#d9e1ef" : "#1f2d4d",
    acc: light ? "#0d5ba8" : "#4d9fff",   // 深海蓝主题色
  };
}
function refreshChartTheme() {
  Object.values(charts).forEach(c => { try { c.dispose(); } catch (e) {} });
  charts = {};
  initOverview(true);
  initThreatTab(true);
}

function ensureChart(el, fn) {
  let c = charts[el.id];
  if (!c) { c = echarts.init(el); charts[el.id] = c; }
  fn(c); c.resize();
}
window.addEventListener("resize", () => Object.values(charts).forEach(c => c.resize()));

/* 折线趋势图（态势总览日志趋势 / 威胁分析威胁趋势共用） */
function drawTrendLine(sel, buckets, color) {
  const el = $(sel); if (!el) return;
  ensureChart(el, c => {
    const th = chartTheme();
    c.setOption({
      grid: { left: 56, right: 24, top: 34, bottom: 42 },
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "line", lineStyle: { color: th.acc } },
        formatter: (ps) => {
          const p = ps[0];
          const b = buckets[p.dataIndex];
          return esc(b.time) + "<br/>" + p.marker + p.seriesName + "：<b>" + p.value.toLocaleString() + "</b>";
        }
      },
      xAxis: {
        type: "category", data: buckets.map(b => b.label), boundaryGap: false,
        axisLabel: { color: th.txt, fontSize: 10 }, axisLine: { lineStyle: { color: th.line } },
        axisTick: { show: false },
      },
      yAxis: { type: "value", minInterval: 1, axisLabel: { color: th.txt }, splitLine: { lineStyle: { color: th.line } } },
      series: [{
        name: "数量", type: "line", data: buckets.map(b => b.count),
        smooth: true, symbol: "circle", symbolSize: 5, showSymbol: buckets.length <= 40,
        lineStyle: { color: color || th.acc, width: 2 },
        itemStyle: { color: color || th.acc },
        areaStyle: { color: "rgba(77,159,255,.13)" },
      }]
    }, true);
  });
}
function drawPie(sel, data) {
  const el = $(sel); if (!el) return;
  ensureChart(el, c => {
    const th = chartTheme();
    c.setOption({
      tooltip: { trigger: "item" },
      legend: { textStyle: { color: th.txt, fontSize: 11 }, bottom: 0, type: "scroll" },
      series: [{ type: "pie", radius: ["34%", "58%"], center: ["50%", "42%"],
                 data: data.filter(d => d.value > 0),
                 label: { color: th.txt, fontSize: 10.5, formatter: "{b}: {c}", labelLine: { length: 6, length2: 6 } } }]
    });
  });
}
function drawTopIps(topIps) {
  const el = $("#thChartIps"); if (!el) return;
  ensureChart(el, c => {
    const th = chartTheme();
    const data = topIps.slice().reverse();
    c.setOption({
      grid: { left: 110, right: 34, top: 10, bottom: 24 },
      tooltip: {},
      /* 横轴样式与访问路径 TOP10 完全一致：降密刻度（splitNumber 3）+ 小字号 +
         自动隐藏重叠标签（hideOverlap），避免窄卡片下数值互相重叠 */
      xAxis: { type: "value", minInterval: 1, splitNumber: 3,
               axisLabel: { color: th.txt, fontSize: 10, hideOverlap: true },
               splitLine: { lineStyle: { color: th.line } } },
      yAxis: { type: "category", data: data.map(d => d.ip), axisLabel: { color: th.txt, fontSize: 11 }, axisLine: { lineStyle: { color: th.line } } },
      series: [{ type: "bar", data: data.map(d => d.count), itemStyle: { color: "#ff6b81" } }]
    });
  });
}
/* 访问路径 TOP10：全量日志按 URI 路径（去 ? 查询串）聚合访问次数，横向条形展示；
   长路径在轴上截断显示，悬停提示展示完整路径与次数 */
function drawTopPaths(list) {
  const el = $("#thChartPaths"); if (!el) return;
  ensureChart(el, c => {
    const th = chartTheme();
    const data = list.slice().reverse();               // 次数最多的显示在最上方
    c.setOption({
      grid: { left: 8, right: 34, top: 10, bottom: 24, containLabel: true },
      tooltip: {
        trigger: "item",
        formatter: (ps) => esc(ps.name) + "<br/>" + ps.marker + "访问 <b>" + ps.value.toLocaleString() + "</b> 次"
      },
      /* 横轴刻度降密（splitNumber 3 + 小字号 + 自动隐藏重叠），避免窄卡片下数值互相重叠 */
      xAxis: { type: "value", minInterval: 1, splitNumber: 3,
               axisLabel: { color: th.txt, fontSize: 10, hideOverlap: true },
               splitLine: { lineStyle: { color: th.line } } },
      yAxis: {
        type: "category", data: data.map(d => d.path),
        axisLabel: { color: th.txt, fontSize: 10.5, formatter: (v) => v.length > 22 ? v.slice(0, 22) + "…" : v },
        axisLine: { lineStyle: { color: th.line } }, axisTick: { show: false },
      },
      series: [{ type: "bar", data: data.map(d => d.count), itemStyle: { color: th.acc } }]
    }, true);
  });
}

/* ---------------- 态势总览 ---------------- */
async function initOverview(force) {
  try {
    const [sum, hist] = await Promise.all([
      getJSON("/api/data/summary"), getJSON("/api/data/histogram")
    ]);
    $("#ovTotal").textContent = sum.total.toLocaleString();
    $("#ovTotalSub").textContent = sum.fileName ? (sum.fileName + " · " + (sum.format || "-")) : "未导入数据";
    $("#ovThreats").textContent = (sum.threats || 0).toLocaleString();
    $("#ovThreatSub").textContent = "占总日志 " + (sum.total ? ((sum.threats || 0) * 100 / sum.total).toFixed(2) + "%" : "-");
    $("#ovRange").textContent = sum.minTimeStr && sum.maxTimeStr ? (sum.minTimeStr + " ~ " + sum.maxTimeStr) : "-";
    $("#ovRangeSub").textContent = "服务器统一按 UTC+8 渲染" + (sum.unknownTime ? " · " + sum.unknownTime + " 行无有效时间" : "");
    $("#ovFormat").textContent = sum.format || "-";
    $("#ovFormatSub").textContent = "导入耗时 " + (sum.importMs || 0) + " ms · 检测命中 " + (sum.formatHitRate || 0) + "%";
    const buckets = hist.buckets || [];
    $("#ovTrendUnit").textContent = buckets.length ? ("按" + hist.unit + " · " + buckets.length + " 个点") : "暂无数据";
    drawTrendLine("#chTrend", buckets);
  } catch (e) { toast("总览加载失败: " + e.message, true); }
}

/* ---------------- 日志回溯 ---------------- */
function currentSearchQs() {
  const p = new URLSearchParams();
  const from = tz8ToEpoch($("#sTimeFrom").value), to = tz8ToEpoch($("#sTimeTo").value);
  if (from) p.set("timeFrom", from);
  if (to) p.set("timeTo", to);
  if ($("#sIp").value.trim()) p.set("ip", $("#sIp").value.trim());
  if ($("#sExcludeIp").value.trim()) p.set("excludeIp", $("#sExcludeIp").value.trim());
  if ($("#sStatus").value.trim()) p.set("status", $("#sStatus").value.trim());
  const smin = parseSizeBytes($("#sSizeMin").value), smax = parseSizeBytes($("#sSizeMax").value);
  if (smin != null && !isNaN(smin)) p.set("sizeMin", smin);
  if (smax != null && !isNaN(smax)) p.set("sizeMax", smax);
  if ($("#sMethod").value) p.set("method", $("#sMethod").value);
  if ($("#sUri").value.trim()) p.set("uri", $("#sUri").value.trim());
  if ($("#sUa").value.trim()) p.set("ua", $("#sUa").value.trim());
  p.set("order", "asc");                              // 列表按时间正序（最早在前，符合回溯阅读）
  return p;
}
async function doSearch() {
  const smin = parseSizeBytes($("#sSizeMin").value), smax = parseSizeBytes($("#sSizeMax").value);
  if (isNaN(smin) || isNaN(smax)) { toast("包大小格式无效，示例：100KB / 2MB / 1024", true); return; }
  if (smin != null && smax != null && smin > smax) { toast("包大小最小值不能大于最大值", true); return; }
  const my = ++sToken;
  sState.page = 1;
  setBtnLoading($("#btnSearch"), true, "检索中…");
  try { await loadSearchPage(my); }
  finally { if (my === sToken) setBtnLoading($("#btnSearch"), false); }
}
async function loadSearchPage(my) {
  const p = currentSearchQs();
  p.set("page", sState.page); p.set("pageSize", sState.pageSize);
  const wrap = $("#sTable").closest(".tbl-wrap");
  wrap.classList.add("loading");
  try {
    const j = await getJSON("/api/search?" + p.toString());
    if (my !== sToken) return;              // 令牌防竞态：丢弃过期响应
    sState.total = j.total;
    $("#sMeta").textContent = "共 " + j.total.toLocaleString() + " 条 · 耗时 " + j.tookMs + " ms · 按时间正序 · 点击行查看详情";
    renderSearchRows(j.rows || []);
    renderPager("#sPager", sState, (np) => {
      sState.page = np;
      loadSearchPage(++sToken).then(() => scrollCardTop("#sTable"));
    });
  } catch (e) { toast("检索失败: " + e.message, true); }
  finally { if (my === sToken) wrap.classList.remove("loading"); }
}
function bindRowExpand(tbody) {
  tbody.querySelectorAll("tr.row-main").forEach(tr => {
    tr.addEventListener("click", () => {
      const d = tr.nextElementSibling;
      if (!d) return;
      const show = d.style.display === "none";
      d.style.display = show ? "" : "none";
      tr.classList.toggle("open", show);
    });
  });
}
function renderSearchRows(rows) {
  const tb = $("#sTable tbody");
  tb.innerHTML = rows.map(r => `
    <tr class="row-main" title="epoch ${r.t} · 点击展开详情">
      <td class="mono">${esc(r.time) || "-"}</td>
      <td class="mono">${esc(r.ip)}</td>
      <td class="mono">${esc(r.method)}</td>
      <td class="mono">${esc(r.status) || "-"}</td>
      <td class="mono" title="${esc(r.uri)}">${esc(r.uri)}</td>
      <td>${fmtBytes(r.bytes)}</td>
    </tr>
    <tr class="row-detail" style="display:none"><td colspan="6">
      <div class="kv">
        <span class="k2">Time (UTC+8)</span><span class="v2 mono">${esc(r.time) || "-"}</span>
        <span class="k2">Source IP</span><span class="v2 mono">${esc(r.ip)}</span>
        <span class="k2">Method</span><span class="v2 mono">${esc(r.method)}</span>
        <span class="k2">Status</span><span class="v2 mono">${esc(statusPhrase(r.status))}</span>
        <span class="k2">URI</span><span class="v2 mono">${esc(r.uri) || "-"}</span>
        <span class="k2">Referer</span><span class="v2 mono">${esc(r.referer) || "-"}</span>
        <span class="k2">User-Agent</span><span class="v2 mono">${esc(r.ua) || "-"}</span>
        <span class="k2">Size</span><span class="v2 mono">${r.bytes > 0 ? fmtBytes(r.bytes) + " (" + r.bytes.toLocaleString("en-US") + " B)" : "0 B"}</span>
        <span class="k2">Epoch (ms)</span><span class="v2 mono">${r.t}</span>
      </div>
    </td></tr>`).join("")
    || `<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:30px">无匹配结果</td></tr>`;
  bindRowExpand(tb);
}
function scrollCardTop(sel) {
  const w = $(sel).closest(".tbl-wrap");
  if (w) w.scrollTop = 0;
}

function renderPager(sel, state, onPage) {
  const el = $(sel);
  const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
  if (state.page > pages) state.page = pages;           // 页码超界自动钳制
  if (state.page < 1) state.page = 1;
  const dis = (b) => b ? "disabled" : "";               // 注意：b 为真时禁用
  let html = "";
  html += `<button data-p="1" ${dis(state.page <= 1)}>首页</button>`;
  html += `<button data-p="${state.page - 1}" ${dis(state.page <= 1)}>上一页</button>`;
  html += `<span class="pg-info">第 ${state.page} / ${pages} 页</span>`;
  html += `<button data-p="${state.page + 1}" ${dis(state.page >= pages)}>下一页</button>`;
  html += `<button data-p="${pages}" ${dis(state.page >= pages)}>末页</button>`;
  html += `<input type="number" min="1" placeholder="页码跳转" value="">`;
  html += `<button class="jump">跳转</button>`;
  el.innerHTML = html;
  el.querySelectorAll("button[data-p]").forEach(b => {
    b.addEventListener("click", () => { if (!b.disabled) onPage(parseInt(b.dataset.p, 10)); });
  });
  const inp = el.querySelector("input");
  const doJump = () => {
    const v = parseInt(inp.value, 10);
    if (!isNaN(v)) {
      if (v < 1 || v > pages) { toast("页码超出范围（1-" + pages + "）", true); return; }
      onPage(v);
    }
  };
  el.querySelector(".jump").addEventListener("click", doJump);
  inp.addEventListener("keydown", e => { if (e.key === "Enter") doJump(); });
}

$("#btnSearch").addEventListener("click", doSearch);
$("#btnSearchReset").addEventListener("click", () => {
  ["#sTimeFrom", "#sTimeTo", "#sIp", "#sExcludeIp", "#sStatus", "#sSizeMin", "#sSizeMax", "#sUri", "#sUa"].forEach(x => $(x).value = "");
  $("#sMethod").value = "";
  doSearch();
});

/* ---------------- 威胁分析 ---------------- */
const THREAT_TYPES = ["SQL注入", "XSS攻击", "命令注入", "路径遍历", "敏感文件访问",
  "Webshell访问", "Webshell执行", "暴力破解", "端口扫描", "反弹Shell特征"];

function fillThreatTypes() {
  const sel = $("#tType");
  if (sel.options.length > 1) return;
  THREAT_TYPES.forEach(t => {
    const o = document.createElement("option");
    o.value = t; o.textContent = t;   // value 为精确类型名，后端 equals 匹配
    sel.appendChild(o);
  });
}
function currentThreatQs() {
  const p = new URLSearchParams();
  if ($("#tType").value) p.set("type", $("#tType").value);
  if ($("#tLevel").value) p.set("level", $("#tLevel").value);
  if ($("#tIp").value.trim()) p.set("ip", $("#tIp").value.trim());
  if ($("#tMethod").value) p.set("method", $("#tMethod").value);
  const st = parseInt($("#tStatus").value, 10);
  if (!isNaN(st)) p.set("status", st);
  const from = tz8ToEpoch($("#tTimeFrom").value), to = tz8ToEpoch($("#tTimeTo").value);
  if (from) p.set("timeFrom", from);
  if (to) p.set("timeTo", to);
  return p;
}
async function doThreat() {
  fillThreatTypes();
  const my = ++tToken;
  tState.page = 1;
  setBtnLoading($("#btnThreat"), true, "查询中…");
  try { await loadThreatPage(my); }
  finally { if (my === tToken) setBtnLoading($("#btnThreat"), false); }
}
async function loadThreatPage(my) {
  fillThreatTypes();
  const p = currentThreatQs();
  p.set("page", tState.page); p.set("pageSize", tState.pageSize);
  const wrap = $("#tTable").closest(".tbl-wrap");
  wrap.classList.add("loading");
  try {
    const j = await getJSON("/api/threat/events?" + p.toString());
    if (my !== tToken) return;
    tState.total = j.total;
    $("#tMeta").textContent = "共 " + j.total.toLocaleString() + " 条 · 耗时 " + j.tookMs + " ms · 1000条/页 · 点击行查看详情";
    renderThreatRows(j.rows || []);
    renderPager("#tPager", tState, (np) => {
      tState.page = np;
      loadThreatPage(++tToken).then(() => scrollCardTop("#tTable"));
    });
  } catch (e) { toast("威胁查询失败: " + e.message, true); }
  finally { if (my === tToken) wrap.classList.remove("loading"); }
}
function renderThreatRows(rows) {
  const tb = $("#tTable tbody");
  tb.innerHTML = rows.map(ev => `
    <tr class="row-main" title="epoch ${ev.t} · 点击展开详情">
      <td class="mono">${esc(ev.time) || "-"}</td>
      <td><span class="type-${esc(ev.type)}">${esc(ev.type)}</span></td>
      <td><span class="lv-${esc(ev.level)}">${esc(ev.level)}</span></td>
      <td class="mono">${esc(ev.ip)}</td>
      <td class="mono">${esc(ev.method)}</td>
      <td class="mono" title="${esc(ev.uri)}">${esc(ev.uri)}</td>
      <td class="mono">${esc(ev.status) || "-"}</td>
    </tr>
    <tr class="row-detail" style="display:none"><td colspan="7">
      <div class="kv">
        <span class="k2">完整 URI</span><span class="v2 mono">${esc(ev.uri)}</span>
        <span class="k2">命中特征</span><span class="v2">${esc(ev.detail)}</span>
        <span class="k2">UA</span><span class="v2 mono">${esc(ev.ua)}</span>
        <span class="k2">威胁类型</span><span class="v2">${esc(ev.type)}（${esc(ev.level)}）</span>
        <span class="k2">状态码</span><span class="v2">${esc(ev.status)}</span>
        <span class="k2">epoch(ms)</span><span class="v2 mono">${ev.t}</span>
      </div>
    </td></tr>`).join("")
    || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:30px">无匹配事件</td></tr>`;
  bindRowExpand(tb);
}
$("#btnThreat").addEventListener("click", doThreat);

/* 威胁页图表：趋势折线 + 类型分布 + 访问路径 TOP10 + 攻击源 TOP10 */
async function initThreatTab(force) {
  fillThreatTypes();
  try {
    const [ov, tr, pth] = await Promise.all([
      getJSON("/api/threat/overview"), getJSON("/api/threat/trend"), getJSON("/api/data/paths")
    ]);
    const buckets = tr.buckets || [];
    $("#thTrendUnit").textContent = buckets.length ? ("按" + tr.unit + " · " + buckets.length + " 个点") : "暂无数据";
    drawTrendLine("#thTrend", buckets, "#ff6b81");
    drawPie("#thChartTypes", Object.entries(ov.byType || {}).map(([k, v]) => ({ name: k, value: v })));
    drawTopPaths(pth.list || []);
    drawTopIps(ov.topIps || []);
  } catch (e) { /* 图表加载失败不阻塞列表 */ }
}

/* ---------------- 数据导入 ---------------- */
const dz = $("#dropZone");
["dragover", "dragenter"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add("over"); }));
["dragleave", "drop"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove("over"); }));
function setChosenFile(f) {
  const el = $("#fileChosen");
  if (f) {
    el.textContent = f.name + "（" + fmtBytes(f.size) + "）";
    el.classList.remove("empty");
  } else {
    el.textContent = "未选择文件";
    el.classList.add("empty");
  }
}
dz.addEventListener("drop", e => {
  if (e.dataTransfer.files.length) {
    $("#fileInput").files = e.dataTransfer.files;
    setChosenFile(e.dataTransfer.files[0]);
    toast("已选择 " + e.dataTransfer.files[0].name);
  }
});
$("#fileInput").addEventListener("change", () => setChosenFile($("#fileInput").files[0]));

let importing = false;
function setProgress(text, pct) {
  $("#impProgressBar").style.width = Math.max(2, Math.min(100, pct)) + "%";
  $("#impProgressText").textContent = text;
}
async function pollImport(jobId) {
  for (;;) {
    await sleep(200);
    let j;
    try { j = await getJSON("/api/import/progress?jobId=" + jobId); }
    catch (e) { continue; }                          // 单次轮询失败不中断
    let pct = j.percent || 0;
    let detail = "";
    if (j.phase === "解析日志") {
      pct = 5 + pct * 0.8;
      detail = (j.total > 0)
        ? " " + (j.processed || 0).toLocaleString() + " / " + j.total.toLocaleString() + " 行"
        : " 已解析 " + (j.processed || 0).toLocaleString() + " 行";
    }
    else if (j.phase === "威胁分析") { pct = 85 + pct * 0.14; detail = " " + (j.processed || 0).toLocaleString() + " / " + (j.total || 0).toLocaleString() + " 行"; }
    else if (j.done) pct = 100;
    setProgress(j.phase + detail + " · " + Math.round(pct) + "%", pct);
    if (j.done) {
      renderImportResult(j.result);
      toast("导入完成：" + (j.result.parsed || 0).toLocaleString() + " / " + (j.result.lines || 0).toLocaleString()
          + " 行，格式 " + j.result.format + "，威胁 " + (j.result.threats || 0).toLocaleString() + " 条");
      break;
    }
    if (j.failed) { toast("导入失败: " + (j.error || "未知错误"), true); break; }
  }
}
$("#btnImport").addEventListener("click", async () => {
  if (importing) return;
  const f = $("#fileInput").files[0];
  if (!f) { toast("请先选择文件", true); return; }
  const form = new FormData();
  form.append("file", f);
  form.append("encoding", $("#impEncoding").value);
  form.append("overwrite", $("#impOverwrite").checked ? "true" : "false");
  form.append("tz", $("#impTz").value);
  importing = true;
  $("#btnImport").disabled = true;
  $("#impProgressWrap").style.display = "";
  $("#impProgressBar").classList.add("active");
  setProgress("上传中… · 0%", 2);
  try {
    const j = await postXhr("/api/import/upload", form, p => setProgress("上传中… · " + Math.round(p * 100) + "%", 2 + p * 3));
    await pollImport(j.jobId);
  } catch (e) {
    toast("导入失败: " + e.message, true);
    setProgress("导入失败", 100);
  }
  $("#impProgressBar").classList.remove("active");
  $("#btnImport").disabled = false;
  importing = false;
});

function renderImportResult(j) {
  const el = $("#impResult");
  el.innerHTML = `
    <table class="audit-table">
      <tr><th>项目</th><th>值</th></tr>
      <tr><td>文件</td><td class="mono">${esc(j.fileName || "-")}</td></tr>
      <tr><td>解析格式</td><td>${esc(j.format || "-")}${j.formatHitRate != null ? "（命中 " + j.formatHitRate + "%）" : ""}</td></tr>
      <tr><td>行数</td><td>${(j.lines || 0).toLocaleString()} 行，成功 ${(j.parsed || 0).toLocaleString()}，跳过 ${(j.skipped || 0).toLocaleString()}</td></tr>
      <tr><td>耗时</td><td>${j.ms} ms（${Math.round((j.lines || 0) / Math.max(1, j.ms) * 1000).toLocaleString()} 行/s）</td></tr>
      <tr><td>日志时间范围</td><td class="mono">${esc(j.minTimeStr || "-")} ~ ${esc(j.maxTimeStr || "-")}</td></tr>
      <tr><td>时区口径</td><td>${esc(j.tzNote || "-")}${j.unknownTime ? " · 无有效时间 " + j.unknownTime + " 行" : ""}</td></tr>
      <tr><td>威胁事件</td><td>${(j.threats || 0).toLocaleString()}</td></tr>
    </table>`;
}

/* ---------------- 启动 ---------------- */
fillThreatTypes();
initOverview();
