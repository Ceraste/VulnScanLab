### 一、 总体评价：定位清晰、工程克制、远超常规毕设水准

你的系统属于**主动式动态应用安全测试（DAST）扫描器**（路线接近 **AWVS / Xray 主动爬虫模式**，而非 Nuclei 的纯静态 POC 模板匹配）。在同类自研/毕设漏扫中，它的工程成熟度非常突出，甚至在几个关键设计上对齐了现代商业漏扫的核心理念：

1. **“基于证据（Proof-Based）”的低误报哲学（对齐 Invicti / Xray）**
   - 严格区分 `confirmed`（已验证）、`lead`（线索）与 `unsupported`（能力/条件受限），不把“500 报错”直接报成 SQL 注入，也不把“字符串原样反射”直接报成 XSS。
   - **XSS** 通过 [browser.py](file:///d:/tmp/vuln-system/backend/app/scanner/browser.py#L303-L314) 的 Playwright `expose_binding("__vulnscan_report")` 在保留目标真实 CSP 与编码的浏览器上下文中确认 JS 执行；**SQLi** 在 [sqli.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/sqli.py#L454-L561) 采用两组真假条件交错采样 + `<INJ>` 回显归一化 + 空结果集保护，逻辑严密。
2. **完整的业务安全护栏（优于大量早期开源扫描器）**
   - 在 [crawler.py](file:///d:/tmp/vuln-system/backend/app/scanner/crawler.py)、[engine.py](file:///d:/tmp/vuln-system/backend/app/scanner/engine.py) 和 [http_client.py](file:///d:/tmp/vuln-system/backend/app/scanner/http_client.py) 实现了三道非幂等/写操作拦截防线（[safety.py](file:///d:/tmp/vuln-system/backend/app/scanner/safety.py)），有效避免“扫一次删库/新增一堆脏数据”的经典痛点。
   - 逐跳校验 HTTP 重定向范围、浏览器 `context.route` 拦截出界请求、`trust_env=False` 规避本机代理污染、429 指数退避、全链路敏感头脱敏等细节说明真正在真实环境踩过坑。
3. **目标无关的自动登录与状态闭环**
   - [auth.py](file:///d:/tmp/vuln-system/backend/app/scanner/auth.py) 支持门禁+登录表单自动语义识别与 401/302 掉线重连；[crawler.py](file:///d:/tmp/vuln-system/backend/app/scanner/crawler.py#L88-L113) 从页面 `<td>/<li>` 提取业务文本作为空搜索框种子值（`_seed_value`），很有巧思。
   - API 与 Worker 解耦、SQLite WAL 原子抢占 + 心跳超时恢复（`interrupted`）、人工复核与基于 `fingerprint` 的复扫对比形成了完整闭环。

---

### 二、 对比主流漏扫系统的核心不足（含代码级缺陷）

#### 1. 流量采集与攻击面发现（对比 Rad / Katana / Xray 被动代理）
* **缺乏“被动代理（MITM Proxy）”与接口文档导入能力**：现代 Web 应用以 Vue/React SPA + JSON REST/GraphQL API 为主。主流扫描器（Xray、Burp、ZAP）最核心的入口是**被动代理监听流量**或**导入 OpenAPI/Swagger/HAR**。目前系统仅靠 HTML 爬虫或手工拼写 `request_templates`，面对前后端分离应用几乎拿不到 API 输入点。
* **SPA 渲染模式（`render_js`）“只看 DOM 不抓包、不交互”**：[browser.py](file:///d:/tmp/vuln-system/backend/app/scanner/browser.py#L139-L210) 的 `crawl_page` 仅提取渲染后 DOM 里的 `a[href]` 和传统 `<form>`，既没有监听 `page.on("request")` 拦截前端发出的 `fetch/XHR`（JSON 请求与自定义 Header），也没有像 **Rad / Katana / Crawlergo** 那样自动填充表单、点击按钮触发路由跳转或解析 JS Bundle 中的隐藏 API 路径。
* **URL 结构去重缺失与参数位置单一**：[crawler.py](file:///d:/tmp/vuln-system/backend/app/scanner/crawler.py#L238-L245) 按完整 URL 字符串判重，遇到 `/news?id=1` ~ `/news?id=100` 或伪静态 `/article/1` ~ `/article/100` 会耗尽默认的 `crawl_max_pages=30` 预算；且暂不支持 RESTful 路径参数、Cookie 参数、常见可控请求头（如 `X-Forwarded-For` / `Referer`）的自动拆解变异。

#### 2. 漏洞检测引擎深度与代码级 Bug（对比 SQLMap / Dalfox / Interactsh）
* **JSON 参数变异存在硬伤**：[mutate.py](file:///d:/tmp/vuln-system/backend/app/scanner/mutate.py#L38-L42) 的 `_replace_in_body` 使用正则 `r'("%s"\s*:\s*")([^"]*)(")'` 替换报文，**只能匹配值为字符串的顶层字段**。一旦遇到数字型 `{"id": 1}`、布尔值或嵌套 JSON `{"filter": {"keyword": "a"}}`，变异会静默失效，实际发出的仍是原始报文。
* **基线重复采样浪费预算 & 缺少“动态噪声掩码”**：
  - **重复请求**：[engine.py](file:///d:/tmp/vuln-system/backend/app/scanner/engine.py#L452-L460) 在 `_scan_point` 内对每个 `(template, param)` 都重新采集 3 次基线——若一个表单有 8 个参数，完全相同的原始请求会被重发 24 次，白白消耗 `request_budget=500`。
  - **动态页面直接放弃布尔盲注**：[baseline.py](file:///d:/tmp/vuln-system/backend/app/scanner/baseline.py#L75-L77) 要求基线相似度 `>= 0.995` 才算稳定，且对全文跑 `difflib.SequenceMatcher`（长页面下有 $O(N^2)$ 性能瓶颈）。真实站点只要带有当前时间戳、随机推荐、每次刷新的 CSRF Token，就会触发 `baseline unstable; boolean diff disabled`（[sqli.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/sqli.py#L255)）。SQLMap 和 Xray 会先通过多次基线对比定位并抹除动态变化区域（Dynamic Content Masking）。
* **SQL 时间盲注覆盖过窄**：[sqli.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/sqli.py#L569-L572) 仅拼接无引号的 ` AND SLEEP(3)` 与 ` AND pg_sleep(3)`，缺少字符串引号闭合（`' AND SLEEP(3)-- `）、MySQL 子查询/算术上下文包装，也未覆盖 MSSQL `WAITFOR DELAY`、SQLite 等，且容易因网络抖动产生误判（未结合线性延迟比例校验，如 `SLEEP(0)` / `SLEEP(2)` / `SLEEP(4)`）。
* **XSS 模块的几处细节瑕疵**：
  - **会话刷新未同步至浏览器**：当扫描中途 Cookie 过期时，[http_client.py](file:///d:/tmp/vuln-system/backend/app/scanner/http_client.py#L377) 或 [engine.py](file:///d:/tmp/vuln-system/backend/app/scanner/engine.py#L288) 刷新了 HTTP 会话，但**全工程从未调用** [browser.py](file:///d:/tmp/vuln-system/backend/app/scanner/browser.py#L127) 预留的 `refresh_session_headers()`，导致后续 Playwright 验证仍携带过期旧 Cookie。
  - **DOM XSS 重复发包且无运行时 Hook**：[xss.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/xss.py#L456) 在 `_dom_hint` 中重发了一次与第 220 行完全相同的 `marker` 请求；且仅靠“参数名出现在 `<script>` 文本中”静态猜测，未利用已集成的 Playwright 注入 `eval` / `innerHTML` / `document.write` Sink Hook 做动态确认。
  - **缺乏字符过滤探测（Char Fuzzing）**：相比 **Dalfox / XSStrike** 先用探针一次性探测 `< > " ' ( ) ;` 哪些字符未转义再按需生成最小 Payload，当前固定枚举 Payload 在有轻量过滤/WAF 的目标上绕过能力较弱。
* **CSRF / Upload / SSRF 自动化程度偏弱（高度依赖手工喂配置）**：
  - **CSRF 忽略 `SameSite` Cookie 导致假阳性**：[csrf.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/csrf.py#L93-L94) 用 `httpx` 强行携带 Cookie 发包，无视了目标 Cookie 的 `SameSite=Lax`（现代浏览器默认值，跨站 POST 不会携带 Cookie）或 `SameSite=Strict` 属性，容易产生在真实浏览器中无法复现的误报；且强依赖人工配置 `read_url`、`probe_field`、`restore_value`。
  - **缺乏通用带外（OOB / DNSLog）平台能力**：[ssrf.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/ssrf.py#L71-L78) 硬编码仅允许 `127.0.0.1/localhost` 目标，不支持对接公网反连平台（如 **Interactsh / Ceye / 自建外网 Callback**），导致远程目标的 SSRF、无回显命令注入、XXE、Log4j/JNDI、Blind XSS 等主流高危漏洞均无法扩展。
* **高频漏洞类型与指纹/POC 体系空白**：缺少主流漏扫标配的**技术栈指纹识别**（根据框架/数据库类型裁剪 Payload，如识别出 MySQL 就不发 PostgreSQL 时间盲注），以及 **路径穿越/任意文件读取（LFI）、越权检测（IDOR 双账号重放）**。

#### 3. 引擎并发性能与系统自身安全性
* **全同步串行与高频查库瓶颈**：单 Worker 串行执行，且 [http_client.py](file:///d:/tmp/vuln-system/backend/app/scanner/http_client.py#L293) 每次发包前后都会调用 [worker.py](file:///d:/tmp/vuln-system/backend/app/worker.py#L121-L132) 的 `_make_cancel_signal` 新建 SQLite 连接查一次库（发 500 个包就额外查库 1000 次！应改为内存缓存每 1~2 秒或由心跳线程顺带同步一次状态）。
* **平台自身安全细节**：
  - **静态报告目录越权裸奔**：[main.py](file:///d:/tmp/vuln-system/backend/app/main.py#L50-L54) 的 `VULNSCAN_API_TOKEN` 鉴权中间件只拦截 `/api`，但第 88 行直接挂载了 `/reports` 静态目录，一旦调用过导出接口，未授权用户可直接访问 `/reports/` 下的 HTML 报告。
  - **凭证落盘未加密**：[models.py](file:///d:/tmp/vuln-system/backend/app/models.py#L47-L65) 中 `Target.session_headers` 与 `ScanTask.limits` 内的登录密码以明文 JSON 存入 SQLite，建议使用本地密钥（如 `cryptography.Fernet`）透明加解密。

---

### 三、 分阶段优化方向建议

你可以根据当前目标（是优先冲刺**高分毕设/论文答辩指标**，还是演进为**实战级扫描工具**），按以下三个优先级推进：

#### P0：低成本、高收益的“修内功”优化（1~3 天即可落地，显著提升准确率与性能）
1. **修复已发现的逻辑闭环缺陷**：
   - 重写 [mutate.py](file:///d:/tmp/vuln-system/backend/app/scanner/mutate.py#L28-L42) 的 JSON 变异：用 `json.loads` 解析 AST，支持任意层级路径（如 `user.id`）及保留/切换原始类型与字符串注入 Payload。
   - 在 [http_client.py](file:///d:/tmp/vuln-system/backend/app/scanner/http_client.py#L257) 或 [engine.py](file:///d:/tmp/vuln-system/backend/app/scanner/engine.py#L288) 会话刷新成功后，立即调用 `self.browser.refresh_session_headers(self.client.session_header_snapshot())`。
   - 删掉 [xss.py](file:///d:/tmp/vuln-system/backend/app/scanner/plugins/xss.py#L456) 中 `_dom_hint` 的重复请求，直接复用首次 `marker` 探测响应。
   - 收紧 [main.py](file:///d:/tmp/vuln-system/backend/app/main.py#L50-L54) 鉴权中间件范围（覆盖 `/reports` 或移除静态挂载统一走 `/api/tasks/{id}/report`）。
2. **基线缓存 + 动态网页脱噪（大幅降低漏报与请求消耗）**：
   - 将 [engine.py](file:///d:/tmp/vuln-system/backend/app/scanner/engine.py#L457) 的基线采集从 `(template, param)` 级提升到 `template` 级缓存复用。
   - 在 [baseline.py](file:///d:/tmp/vuln-system/backend/app/scanner/baseline.py) 中利用 3 次基线采样的行级 Diff 找出动态变化行（时间戳、随机 nonce），记录动态掩码并在后续布尔对比时剔除，再用轻量级 SimHash / 分词 Jaccard 替代全文 `SequenceMatcher`。
3. **优化取消信号检查**：在 [worker.py](file:///d:/tmp/vuln-system/backend/app/worker.py#L134-L153) 的 `_heartbeat_loop` 心跳线程中顺便读取一次 `task.status == "cancel_requested"` 置位内存 `Event`，避免 `HttpClient` 每次请求查库。

#### P1：对齐现代漏扫的核心架构升级（大幅提升覆盖面与自动化水平）
1. **升级 Playwright 动态爬虫为“网络流量劫持爬虫”（类 Rad / Katana）**：
   - 在 [browser.py](file:///d:/tmp/vuln-system/backend/app/scanner/browser.py) 的 `crawl_page` 中挂载 `page.on("request")`，自动捕获前端发出的同源 `XHR / fetch` 请求（含 Method、JSON Body、Headers）直接转为 `RequestTemplate`；并加入 URL 结构化去重（将纯数字路径段或同类参数归并）。
   - 增加 **OpenAPI (Swagger) / HAR 导入接口**，一键将前端抓包或接口文档转化为 `RequestTemplate`，彻底打通前后端分离应用的扫描能力。
2. **提升 CSRF / SSRF / DOM XSS 的真实性与自动化**：
   - **CSRF**：在检查跨站请求前先解析登录态 `Set-Cookie` 的 `SameSite` 属性，或直接用 Playwright 构造跨源页面发起表单提交（兑现 README 中提到的真实跨站浏览器验证）；同时支持自动识别含状态修改字段但无 Token 的表单做只读安全评估。
   - **SSRF / OOB**：在 [callback.py](file:///d:/tmp/vuln-system/backend/app/scanner/callback.py) 抽象统一的 `OOBProvider` 接口，本地测试走内置 `CallbackServer`，远程测试允许配置公网反连地址或集成 `Interactsh` API，从而顺带解锁远程 SSRF、XXE、OOB SQLi 与命令注入。
   - **DOM XSS**：在 Playwright `context.add_init_script` 中 Hook `Element.prototype.innerHTML`、`document.write`、`eval`、`location.assign` 等危险 Sink，一旦检测到本次 `marker` 流入 Sink 即升级为高价值 DOM 线索或自动构造执行 Payload。

#### P2：向工程化/实战级平台演进（中长期路线）
1. **引入“前置指纹识别 + 轻量 YAML POC 引擎”**：在采集阶段识别 Server / 框架（Spring、Django、Laravel、ThinkPHP）/ 数据库特征，既能指导 SQLi 插件精准选择对应数据库的时间盲注语法，又能加载类似 Nuclei 的声明式 YAML 规则检测常见未授权与已知 CVE。
2. **双账号越权检测插件（IDOR / BAC）**：利用系统现有的 `AuthSession` 能力，允许为 Target 配置“高权限账号 A + 低权限账号 B（或未登录态）”，对采集到的业务读取接口用低权限凭证重放并与基线对比相似度——这是目前国内企业内部自研漏扫最看重的实战能力之一。
3. **异步并发改造**：将扫描核心从同步阻塞迁移至 `asyncio`（`httpx.AsyncClient` + `playwright.async_api` + 令牌桶限流），在保持目标限速（如 5 RPS）的前提下，实现多输入点流水线并发与多任务 Worker 池调度。

如果你希望针对其中某几项（例如**修复现有代码 Bug + 基线缓存/动态掩码优化**，或**为 Playwright 爬虫加上 XHR/API 自动捕获**）直接动手改造，告诉我优先级即可，我可以帮你逐步落地实现并补齐对应的 `pytest` 用例。