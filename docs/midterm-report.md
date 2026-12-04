# 中期报告（草稿）

编制日期：2026-11-28
题目：《基于插件化架构的 Web 常见漏洞扫描系统的设计与实现》

> 本报告只填写**实际开发、实际运行**得到的内容；指标与截图均来自本轮本地靶场运行。

## 1. 需求与范围

中期交付 SQL 注入与反射型 XSS 两类检测的可演示闭环，并具备任务、结果、证据与 HTML 报告。

支持范围（明确声明）：

| 项 | 本期范围 |
|---|---|
| 输入点 | URL 查询参数、普通 POST 表单（`application/x-www-form-urlencoded`）、用户内联请求模板 |
| 页面采集 | 同允许范围内的 HTML 链接与表单，深度 2 / 最多 30 页 |
| SQL 注入 | 错误线索 + 数字型/字符串型布尔差异（不提取数据、不写库） |
| XSS | 反射型：HTML 文本、双引号/单引号/无引号属性上下文，Playwright 真实执行确认 |
| 会话 | 任务级 Cookie / 请求头 |
| 存储 | 系统侧 SQLite；靶场侧 SQLite（`lab.db`） |

## 2. 架构

三进程：Vue 前端（构建产物挂在 `/app/`）→ FastAPI（接口）→ SQLite(WAL) → 独立 Worker（单消费者，心跳/取消/中断识别）。
插件化：`Plugin.run(ScanContext) -> PluginResult`，五个模块共享任务、基线、证据与报告格式。

详见 `docs/architecture.md`。

## 3. 检测原理

### 3.1 SQL 注入

1. 语法探测取**相对基线新增**的数据库错误特征（避免旧错误误判）。
2. 两组真假条件：数字型 `AND 1=1 / AND 1=2`；字符串型 `' AND '1'='1' -- ` / `' AND '1'='2' -- `。
3. 真/假各两次**交错**执行；响应中把各自 payload 替换为 `<INJ>` 消除回显干扰。
4. 判定：真假可区分 + 真条件回落到基线表格行数与状态码 + 重复采样一致 + 两组都通过。
5. 只有错误线索而无布尔证据 → `lead/low`；基线不稳定或 5xx → 不做布尔判断。

### 3.2 反射型 XSS

1. 唯一随机标记定位反射与上下文。
2. 非 HTML 响应直接结束（JSON 反射不是 XSS）。
3. payload 必须**整段原样**反射；实体编码只转义 `<>`，不能用“token 仍出现”判定可注入。
4. 浏览器中 `expose_binding` 回调携带 `page/frame`，以本次 token 作为执行证据。
5. 保留 CSP；CSP 阻断、编码生效、超时、上下文不支持分别记录真实原因。
6. 全部 payload 被编码/过滤 → 无发现（视为已修复）。

## 4. 数据库设计

| 表 | 关键字段 |
|---|---|
| `targets` | base_url、allowed_hosts、allowed_path_prefixes、session_headers(JSON) |
| `scan_tasks` | modules、entry_urls、limits、status、phase、心跳、请求数、输入点进度 |
| `request_templates` | 模板复用（本期以任务内联模板为主） |
| `module_runs` | 模块状态、覆盖/未支持点、请求数、发现数、原因 |
| `findings` | rule_id、category、位置、severity、confidence、status、fingerprint、evidence_ids |
| `evidence` | probe_id、kind、请求摘要(脱敏)、响应片段、差异摘要、extra |

风险等级与置信度分开存储；`fingerprint` 支持后续复扫对比。

## 5. 实测结果

环境：Windows 11 / Python 3.9 / Playwright Chromium / 本地靶场。

任务 `2b71b7c7d4564452ac04dc09732c5483`：8 个输入点、164 次请求、约 16 秒。

| 模块 | 状态 | 输入点 | 请求 | 发现 |
|---|---|---|---|---|
| sqli | completed | 8 | 104 | 2 |
| xss | partial | 8 | 26 | 4 |

- SQL：`/sqli/numeric`、`/sqli/string` 均 confirmed/high，附两组真假对照与相似度、业务行数。
- XSS：`/xss/reflect`、`/xss/attr`(双引号属性)、POST `/form/post_reflect_submit` 均浏览器确认。
- 修复页面：参数化与输出编码页面均无 confirmed 发现。
- CSP 页面：lead/low，记录完整 `Content-Security-Policy` 头。

完整用例与统计见 `docs/test-cases.md`（12 类用例，96 项自动化测试全部通过）。

## 6. 局限

1. 爬虫不执行 JS；动态接口不会被发现。
2. SQL 仅只做存在性验证，无时间盲注、无数据提取。
3. XSS 上下文覆盖有限（script/URL 属性/模板语法未支持）。
4. 布尔阈值（0.98 / 0.995）在极端动态页面需人工复核。
5. CSRF / 文件上传 / SSRF 尚未实现，占位插件明确返回 unsupported。

## 7. 下一步

第 2 周：文件上传（类型策略 + 保存/读取核实 + 清理）与 CSRF（真实跨站 + 业务状态变化）。
第 3 周：SSRF（受控回调 + 探测编号关联）、复扫对比。
第 4 周：冻结版本、五类实验统计、部署脚本与演示材料。