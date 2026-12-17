# LogLens — web日志分析与回溯平台

纯本地运行的 Web 日志态势感知、威胁分析与检索回溯平台。单个可执行 jar，零外网依赖（Bootstrap / ECharts 全部内嵌），导入即分析，开箱即用。

![态势总览](docs/screenshots/overview.png)

## 特性

- **纯本地、单 jar 部署**：`java -jar` 即可运行，无数据库、无外部服务、无 CDN 依赖
- **四页签工作台**：态势总览 / 威胁分析 / 日志回溯 / 数据导入
- **流式导入引擎**：上传文件不整读进内存，分批并行解析 + 字符串去重池，单文件 1000 万行（1.9GB）实测导入 3 分 26 秒，零 OOM
- **多格式自动检测**：Apache/Nginx Combined 与 Common(CLF)、Tomcat CLF、JBoss 访问日志（无 ident/user 变体）、Tomcat 自定义时间格式、IIS W3C 扩展与 WebLogic W3C（#Fields 引号字段感知，支持 IIS/WebLogic 混合共存在同一文件）、JSON Lines、通用空格分隔；行尾附加字段（如 nginx $request_time、Tomcat %D 耗时）自动容忍；混合中间件日志逐行自适应解析
- **10 类威胁检测**：SQL注入 / XSS攻击 / 命令注入 / 路径遍历 / 敏感文件访问 / Webshell访问 / Webshell执行 / 暴力破解 / 端口扫描 / 反弹Shell特征，另有基于时间窗口的行为规则（60 秒内 ≥10 次 401/403 判暴力破解、60 秒内探测 ≥50 个不同路径判端口扫描）
- **精确回溯检索**：时间范围、来源/排除 IP（支持 CIDR）、状态码（精确值与 400-499 区间）、请求方法、包大小（支持 KB/MB/GB）、URI / UA 关键字；时间正序/倒序分页，行内展开全量字段
- **统一时间口径**：解析仅发生一次（epoch 毫秒），展示固定按 UTC+8 渲染，杜绝浏览器时区二次换算
- **明暗双主题**：默认白天主题，右上角一键切换，图表配色随主题自适应重绘
- **访问路径 TOP10**：全量日志按 URI 路径（去查询串）聚合，与攻击源 IP TOP10 并列展示

## 界面

| 态势总览 | 威胁分析 |
| --- | --- |
| ![overview](docs/screenshots/overview.png) | ![threat](docs/screenshots/threat.png) |

| 日志回溯 | 数据导入 |
| --- | --- |
| ![search](docs/screenshots/search.png) | ![import](docs/screenshots/import.png) |

## 快速开始

环境要求：JDK 8+（已在 JDK 8 / 21 验证）。

```bash
# 构建（Maven 3.6+）
mvn -DskipTests package
# 产物：target/weblog-lens.jar

# 运行（默认端口 8081）
java -jar target/weblog-lens.jar

# 大数据量建议显式指定堆（1000 万行级实测堆峰值约 1.7GB）
java -Xmx2g -jar target/weblog-lens.jar

# 自定义端口
java -jar target/weblog-lens.jar --server.port=9090
```

浏览器访问 `http://localhost:8081`，在「数据导入」页上传日志文件即可开始分析。

> 说明：数据保存在内存中，进程重启后需重新导入。10M 级数据建议 `-Xmx2g` 起步；堆不足时导入可能失败，属预期保护行为。

## 使用指南

1. **导入数据**：拖拽或点击选择日志文件（支持 UTF-8 / GBK 编码，可指定无时区日志的解释时区，默认 Asia/Shanghai），点击「开始导入」，进度条分「解析日志 → 威胁分析」两阶段实时反馈，完成后展示行数 / 跳过数 / 耗时 / 速率 / 时间范围 / 威胁事件数。
2. **态势总览**：日志总量、威胁事件、时间范围、解析格式四张统计卡 + 全量日志趋势折线（粒度按时间跨度自适应：天 / 小时 / 5 分钟）。
3. **日志回溯**：左侧条件面板组合检索，支持 CIDR 与包大小单位换算；列表默认时间倒序，可切换正序（最早在前），单页最多 10000 条，点击任意行展开完整字段。
4. **威胁分析**：威胁趋势、威胁类型分布（饼图）、访问路径 TOP10、攻击源 IP TOP10 四图联动，下方威胁事件表支持按类型 / 等级 / 来源IP / 方法 / 状态码 / 时间段过滤，点击行查看命中特征与完整 URI。

## 压测报告（1000 万行）

测试环境：2 核 CPU / 3.9GB 内存容器，`-Xmx2600m`，JDK 21，单文件 1.9GB。

| 指标 | 结果 |
| --- | --- |
| 导入行数 | 10,000,000 / 10,000,000（跳过 0） |
| 导入耗时 | 206s（≈ 48,500 行/s，含威胁分析全量规则） |
| 堆峰值 | ≈ 1.7GB（无 OOM） |
| 威胁事件 | 727,047 条，与理论预期**逐类型精确一致**（10 类全部对账） |
| TOP10 路径 / IP | 与独立统计结果**精确一致** |
| 全量检索（1000 万行无过滤 + 排序） | 首次 ≈ 1.1s，JIT 预热后 ≈ 0.35s |
| 带过滤检索（URI 关键字 / 状态码 / CIDR） | 0.3s ~ 2.5s |
| 威胁事件过滤查询 | 27 ~ 130ms |
| 聚合接口（summary / trend / overview / paths） | 5ms ~ 1.1s |

## API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/data/summary` | 数据总量、时间范围、格式、导入元信息 |
| GET | `/api/data/histogram` | 全量日志趋势（自适应桶粒度，空桶补零） |
| GET | `/api/data/paths?top=10` | 访问路径 TOP N（去查询串聚合） |
| GET | `/api/filter-options` | 方法 / 状态码 / 高频 IP 下拉选项 |
| GET | `/api/search` | 日志检索：`timeFrom`/`timeTo`(epoch ms)、`ip`/`excludeIp`(CIDR)、`method`、`status`(如 `200,404` 或 `400-499`)、`statusMin`/`statusMax`、`sizeMin`/`sizeMax`(字节)、`uri`、`ua`、`order=asc\|desc`、`page`、`pageSize`(≤20000) |
| GET | `/api/threat/overview` | 威胁总量、分类型/分等级计数、攻击源 TOP10、小时分布 |
| GET | `/api/threat/trend` | 威胁趋势（与日志趋势同口径） |
| GET | `/api/threat/events` | 威胁事件：`type`/`level`/`ip`/`method`/`status`/`timeFrom`/`timeTo`/`page`/`pageSize` |
| POST | `/api/import/upload` | multipart 导入：`file`、`encoding`(utf-8/gbk)、`overwrite`、`tz`；返回 jobId |
| GET | `/api/import/progress?jobId=` | 导入进度：阶段 / 已处理 / 百分比 / 结果 |

## 项目结构

```
weblog-lens/
├── pom.xml                          # Spring Boot 2.7.18 / Java 8（--release 8）
├── src/main/java/com/loglens/
│   ├── LogLensApplication.java      # 启动入口
│   ├── log/                         # 解析与存储核心
│   │   ├── LogParser.java           #   多格式解析 + 格式自动检测
│   │   ├── LogRow.java              #   规范化日志行（epoch 毫秒唯一时间源）
│   │   ├── LogStore.java            #   内存日志库 + 聚合统计
│   │   ├── TimeParse.java           #   全链路唯一时间转换入口（自校验）
│   │   └── Trend.java               #   趋势桶粒度自适应
│   ├── threat/
│   │   ├── ThreatService.java       #   10 类威胁规则引擎 + 窗口行为规则
│   │   └── ThreatEvent.java
│   └── web/
│       ├── ApiController.java       # 全部 REST 接口
│       ├── ImportService.java       # 流式异步导入（分批并行 + 字符串去重池）
│       └── ApiErrorAdvice.java      # 统一错误响应
├── src/main/resources/
│   ├── application.properties       # 端口 / multipart / 日志级别
│   └── static/                      # 前端单页（Bootstrap 5.3.3 + ECharts 5.4.3 内嵌）
├── sample-logs/                     # 多格式样例日志与生成器脚本
│   ├── sample-access-3k.log         #   含威胁流量的演示数据（可直接导入）
│   ├── sample-apache-combined.log   #   各格式样例
│   └── gen_sample_log.py
└── docs/screenshots/                # README 截图
```

## 技术栈

Java 8（`--release 8`，JDK 8/21 均可运行） · Spring Boot 2.7.18（内嵌 Tomcat） · Bootstrap 5.3.3 · ECharts 5.4.3 · 原生 JavaScript（无构建步骤）

## 常见问题

- **端口被占用**：`--server.port=9090` 换端口启动。
- **导入大文件失败 / 内存不足**：加 `-Xmx`（参考压测：1000 万行 ≈ 1.7GB 堆峰值）。
- **状态码检索**：支持精确值（`200,404`）与区间（`400-499`）；`206` 是合法的断点续传状态码，正常展示。
- **包大小检索**：输入框支持 `1KB` / `50MB` / `2GB` 等单位，内部换算为字节比较。

## 许可证

[MIT](LICENSE)
