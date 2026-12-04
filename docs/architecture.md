# 架构设计

## 1. 进程模型

```
Vue 前端 ──HTTP──> FastAPI（接口进程） ──读写──> SQLite（WAL）
                        │
                        └──新建任务（queued）──> 独立 Worker 进程 ──执行──> 目标
                                                  │
                                                  └──写回 module_runs / findings / evidence
```

- 接口进程只做校验与查询，**不执行扫描**（避免扫描占用请求生命周期）。
- Worker 是唯一消费者，单任务串行；通过 `UPDATE ... WHERE status='queued'` 的 rowcount 保证只领取一次。
- 心跳每 5 秒写一次；启动时把心跳超过 120 秒的 `running` 任务标记为 `interrupted`。
- 取消：接口把 `running` 置为 `cancel_requested`，Worker 在每个探测前检查，停止安排新探测并保留已有结果。

## 2. 扫描流水线

```
范围校验 → 采集(链接/表单/内联模板) → 组装输入点 → 每点: 基线×N
        → 模块插件(单参数变异) → 去重 → 证据 → 报告
```

每个输入点执行顺序：`baseline`（3 次采样）→ 各启用插件 → 合并 `PluginResult`。
任何插件异常只影响该插件该点，记入 `module_runs.error`，不污染任务状态。

## 3. 公共模型

| 模型 | 职责 |
|---|---|
| `RequestTemplate` | 方法、URL、头、body、参数列表、来源页面 |
| `ParameterRef` | 名称 + 位置(query/form/json/upload/header) + 原值 |
| `ScanContext` | 插件上下文：范围、模板、参数、基线、客户端、限制、取消信号、证据池 |
| `FindingRecord` | 规则、类别、位置、风险、置信度、状态、证据、修复建议 |
| `EvidenceRecord` | 探测编号、类型(http/browser/callback/diff)、请求摘要、响应片段、差异摘要 |
| `PluginResult` | 发现、状态、输入点计数、请求数、未支持/失败原因 |

## 4. 插件接口

```python
class Plugin:
    name: str
    supported_locations: tuple[ParamLocation, ...]
    def supports(self, ctx) -> bool
    def run(self, ctx: ScanContext) -> PluginResult
```

未实现模块返回 `ModuleStatus.UNSUPPORTED` 且 `findings=[]`；引擎把未支持的参数位置也记为 unsupported。

## 4.1 副作用防护（三道防线）

| 层 | 位置 | 职责 |
|---|---|---|
| 1 | `crawler.form_templates` | 表单/链接进入探测范围前分类，写操作跳过并记录 |
| 2 | `engine._build_points` | 组装输入点时复核（覆盖内联模板），并过滤模块不支持的参数位置 |
| 3 | `HttpClient.request` | 发送前拦截，抛 `StateChangingBlocked`，请求不会发出 |

规则见 `scanner/safety.py`：路径动作词、非幂等方法、敏感字段名。
显式放行用 `limits.allowed_stateful_paths` 或 `limits.allow_stateful`。
被跳过的请求写入任务 `notes`，报告与前端都会展示。

## 5. SQL 注入判定

1. **错误线索**：6 个语法探测（排序/分页参数再加表达式探测），收集相对基线**新增**的
   全部错误特征；国产库（达梦/金仓/高斯/OceanBase/TiDB）与 JVM/.NET 驱动报错也在特征库内。
2. **多风格布尔差异**：依次尝试
   `numeric_suffix`（`AND 1=1`）、`numeric_or`、`string_and[-- ]`、`string_and[#]`、
   `string_or`、`quoted_numeric`（`' AND 1=1 -- `）。
   数字参数在数字型失败后会回落到字符串型，覆盖 `WHERE id='{id}'` 这类写法。
3. **执行方式**：真/假**交错**两次；每个风格两组条件，成功即停（`sqli_max_styles` 控制上限）。
4. **回显归一化**：把 payload 及其 HTML 实体编码形式统一替换为 `<INJ>`。
5. **方向判定**：一侧贴近基线（相似度 ≥0.93）且与另一侧拉开 ≥0.08 → 认定方向；
   `true_matches` 为常规 AND，`false_matches` 为 OR 型（真条件返回全表）。
6. **确认条件**：两组条件同方向、各自重复采样一致、假/真可区分。
   反转方向给 `medium` 置信度。
7. **可选时间盲注**：`sqli_time_based=true` 时用 3 秒延迟与 0 秒对照，两次复测均成立才确认。
8. **空结果保护**：基线业务行数为 0 时明确标为“无法可靠判断”，并提示为搜索参数提供种子值。

## 6. XSS 判定

1. 随机唯一标记 → 定位**最多 3 处**反射位置 → 逐处推断上下文
   （HTML 文本 / 双引号 / 单引号 / 无引号属性 / 事件属性 / `<script>` / JSON 脚本块 /
   注释 / URL 属性 / `<textarea>` / `<title>` / `srcdoc`）。任一上下文执行成功即确认。
2. 非 HTML 响应（JSON/文本）→ 直接结束，不产生发现。
3. 仅支持上下文才做浏览器验证；不支持则记 `lead` 并写明原因。
4. payload 必须**整段原样**出现在响应里；仅 token 出现（实体编码只转义 `<>`）不算可注入。
5. 全部 payload 被编码/过滤 → 不产生发现（视为已修复）。
6. Playwright：`expose_binding("__vulnscan_report")` 在页面内调用，回调携带 `source.page/frame`；
   GET 直接导航带 payload 的 URL，POST 打开 `source_url` 表单页并由页面脚本注入值后提交。
7. 路由拦截：`context.route("**/*")` 拦截出范围请求；`ignore_https_errors` 仅用于测试环境。
8. **执行证据** = 当前页面/框架出现本次 token 的绑定回调；截图只作辅助。
9. **CSP 解析**：记录被哪条指令拦下（`script-src`/`default-src` 是否含 `'unsafe-inline'`）。
10. **编码细节**：记录实际发生的变换（`<`→`&lt;`、引号实体化、反斜杠转义）。
11. **DOM 线索**：标记未在 HTML 反射、但参数名出现在内联脚本中 → 记为线索，不冒充确认。
12. **存储型**（`xss_stored=true` + 提交路径放行）：提交 → 回读 → 浏览器确认。

## 7. 错误与诚实性

| 情况 | 记录 |
|---|---|
| 未实现模块 | `module_runs.status=unsupported` + 原因 |
| 参数位置不支持 | 该点计入 `points_unsupported` |
| 基线不可用 / 5xx | 插件 `failed` 或 `partial` + 原因 |
| 预算耗尽 | 任务 `error` 记录，剩余点不再执行 |
| Worker 中断 | 任务 `interrupted` + `worker heartbeat lost` |
| 无输入点 | 全部模块 `unsupported`，不产生发现 |

## 8. 安全设计

- 响应片段在报告与前端均以**转义文本**呈现（Jinja2 `autoescape` + 前端 `{{ }}`/`<pre>`）。
- 请求摘要中对 `Cookie/Authorization/X-Api-Key/Set-Cookie` 一律替换为 `***redacted***`。
- API 的 `TargetOut` 只返回 `session_header_names`，不回传值。

## 9. 上传 / CSRF / SSRF 判定

### 9.1 文件上传

1. 用业务允许的类型做一次基线上传，确认接口可用；
2. 用明确不允许的类型（`.php`/`.jsp` 等）上传，观察是否被接受；
3. 若配置了结果地址，回读文件并核对唯一标记，确认「已落地且可访问」；
4. 配置了清理接口则自动清理并记录状态；
5. 分级：可访问 → `upload.type_bypass`（high）；仅被接受 → `upload.type_accepted`（medium）。

### 9.2 CSRF

1. 读取业务状态（`read_url`）；
2. 移除防 CSRF 令牌，并携带跨站 `Origin/Referer` 提交一次可恢复的修改；
3. 复查状态，只有探针值真的出现在状态页才确认；
4. 无论结果如何都尝试恢复原值并记录；
5. 仅「没有 Token」或「返回 200」不构成结论。

### 9.3 SSRF

1. 仅对 URL 语义的参数（名称或取值像 URL）探测；
2. 每个探测生成独立 token，构造回调地址交给目标；
3. 回调服务记录来源、路径与 UA；收到本次 token 才确认；
4. 探测由 HTTP 客户端发起，不使用浏览器，避免浏览器自行加载造成误判；
5. 回调只监听回环地址，远程目标返回 unsupported 并说明原因。


## 10. 第二轮工程改造（对照评审意见）

### 10.1 逻辑闭环修复

- **JSON 变异**：`mutate.set_json_path` 按 `a.b[0].c` 路径就地修改，支持任意层级、
  数字/布尔类型保留；非严格 JSON 退回文本替换。引擎会把 JSON 报文拆成全部标量路径。
- **会话刷新同步**：`HttpClient` 刷新成功后回调 `engine._sync_browser_session`，
  浏览器侧 Cookie 随之更新，避免 Playwright 继续使用过期会话。
- **DOM 线索去重**：`_dom_hint` 复用首次探测响应，不再重复请求。
- **报告目录鉴权**：令牌中间件同时覆盖 `/api` 与 `/reports`。
- **取消信号**：Worker 心跳线程顺带把 `cancel_requested` 同步到内存 `Event`，
  每个请求不再查库。
- **基线缓存**：按模板缓存基线采样，同一表单多个参数不再重复采样。

### 10.2 动态内容脱噪

- `extract_dynamic_tokens` 用多次采样做片段级 diff，并扩展到完整词；
  `mask_noise` 额外覆盖时间戳、uuid、长随机串；
- 稳定性判定基于脱噪后的 Jaccard 相似度（长页面 O(n)）；
- SQL 布尔比较同时应用掩码，真实站点的时间戳/随机推荐不再导致“无法判断”。

### 10.3 覆盖面升级

- **动态爬虫**：`browser.crawl_page` 监听 `xhr/fetch`，抓取 Method/URL/Headers/Body，
  转为请求模板（JSON 报文自动拆解嵌套路径）；`structural_key` 把数字段与 uuid 归并去重。
- **接口导入**：`POST /api/import/openapi|har` 把接口文档/抓包转成 `request_templates`。
- **DOM XSS**：`verify_dom_sink` 注入 init script 劫持危险 Sink，标记流入即确认；
  再按 Sink 类型构造执行 payload 尝试升级为 high。
- **SSRF OOB**：`OOBProvider` 抽象，本地 `CallbackServer` 或外部反连平台
  （`base_url` + `poll_url`），远程目标因此可用。
- **CSRF SameSite**：解析 Set-Cookie 或读取配置；Lax/Strict 下跨站不可复现，
  只保留线索，避免误报。
- **时间盲注**：新增引号闭合、MSSQL `WAITFOR`、PostgreSQL，并用 0/半/全延迟三点
  做线性校验 + 两次复测。


## 11. 多账号越权检测（authz）

- **账号解析**：`engine._parse_accounts()` 读 `limits.accounts`；每个账号带
  `level`（high/medium/low），**权限最高者作为主账号**（同级取第一个）；
  显式 `limits.login` 优先作为主账号。
- **会话**：主账号沿用现有 `AuthSession`；仅**权限低于主账号**的账号会建立会话参与比对
  （登录失败只记录，不阻断扫描）。匿名身份能力保留在 API 层，界面不提供。
- **请求隔离**：`HttpClient.request_as(headers, ...)` 临时以指定会话发送请求，
  不合并主会话，也不触发主会话刷新。
- **端点筛选**：只比对敏感端点（管理类路径关键词，或带 `id/uid/order_id` 等对象参数）；
  公告、文件列表等公共页面不参与，避免把共享页面报成越权。
- **比对**：先由主账号取一次内容，再用每个次级账号重放；正文规范化后用字符级相似度
  （小页面）或 Jaccard（长页面），≥ 阈值且状态 200 且非登录页才判定。
- **产出**：`authz.unauthenticated_access`（匿名可读）、`authz.cross_account_access`（跨账号可读），
  附账号名、相似度与响应片段作为证据。
