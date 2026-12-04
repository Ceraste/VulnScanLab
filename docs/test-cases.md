# 测试用例与实测结果

## 1. 环境

| 项 | 值 |
|---|---|
| 系统 | Windows 11 (10.0.26200) |
| Python | 3.9.1（项目 venv） |
| 靶场数据库 | SQLite（`lab/lab.db`） |
| 浏览器 | Playwright Chromium 131（headless） |
| 扫描目标 | `http://127.0.0.1:5000/`（本地靶场，明确授权） |
| 限速 | 20 req/s（演示）/ 2 req/s（默认） |

## 2. 用例表（md 9.1 对应的 12 类）

| 编号 | 场景 | 靶场路由 | 预期 | 实测 |
|---|---|---|---|---|
| SQL-01 | 探测后新增数据库语法错误 | `/sqli/numeric?id=1` | 保存错误线索 | ✅ 错误特征 `": syntax error"` 被捕获 |
| SQL-02 | 数字型稳定布尔差异 | `/sqli/numeric?id=1` | 高置信确认 | ✅ `sqli.boolean_diff` confirmed/high |
| SQL-03 | 字符串型稳定布尔差异 | `/sqli/string?q=laptop` | 高置信确认 | ✅ `sqli.boolean_diff` confirmed/high |
| SQL-04 | 参数化查询页面 | `/sqli/numeric_fixed`、`/sqli/string_fixed` | 不确认 | ✅ 无 confirmed |
| SQL-05 | 与数据库无关的 500 | `/sqli/error500?id=1` | 记录异常，不确认 | ✅ 无 confirmed |
| SQL-06 | 随机噪声页面 | `/sqli/noise?q=hello` | 抑制误报 | ✅ 基线不稳定 → 关闭布尔判断 |
| XSS-01 | HTML 文本执行无害标记 | `/xss/reflect?q=` | 浏览器确认 | ✅ `xss.reflected_executed` confirmed/high |
| XSS-02 | 属性上下文执行 | `/xss/attr?q=`、`/xss/single?q=`、POST `/form/post_reflect_submit` | 浏览器确认 | ✅ 双引号属性、POST 表单均确认 |
| XSS-03 | 正确输出编码 | `/xss/fixed?q=` | 不确认 | ✅ 无任何发现（payload 未原样反射） |
| XSS-04 | 仅 JSON 反射 | `/xss/json?q=` | 不确认 | ✅ 非 HTML 响应直接结束 |
| XSS-05 | 未转义但 CSP 阻止 | `/xss/csp?q=` | 线索 + 阻断原因 | ✅ lead，记录完整 CSP 头 |
| XSS-06 | 原页面本来有脚本/弹窗 | `/xss/script?q=` | 无本次标记则不确认 | ✅ 输入已编码 → 无发现 |

补充：`/xss/unknown`（不支持的上下文）→ `lead` + `points_unsupported`。

## 3. 全链路实测（任务 `2b71b7c7d4564452ac04dc09732c5483`）

输入点 8 个，请求 164 次，耗时约 16 秒（20 req/s）。

| 模块 | 状态 | 输入点 | 未支持 | 请求 | 发现 |
|---|---|---|---|---|---|
| sqli | completed | 8 | 0 | 104 | 2 |
| xss | partial | 8 | 0 | 26 | 4 |

发现明细：

| 状态 | 类别 | 置信度 | 规则 | 位置 | 上下文 |
|---|---|---|---|---|---|
| confirmed | sqli | high | sqli.boolean_diff | `/sqli/numeric` query:id | boolean |
| confirmed | sqli | high | sqli.boolean_diff | `/sqli/string` query:q | boolean |
| confirmed | xss | high | xss.reflected_executed | `/xss/reflect` query:q | html_text |
| confirmed | xss | high | xss.reflected_executed | `/xss/attr` query:q | attr_double_quoted |
| confirmed | xss | high | xss.reflected_executed | `/form/post_reflect_submit` form:nick | html_text |
| lead | xss | low | xss.reflected_lead | `/xss/csp` query:q | html_text（CSP 阻断） |

修复页面（`numeric_fixed`、`string_fixed`、`xss/fixed`、`xss/json`）均无 confirmed 发现。

## 4. 指标

固定上述 12 类用例（7 个存在漏洞、5 个负例）：

- SQL：TP=2（SQL-02/03），FP=0，FN=0 → Precision = 1.00（2/2），Recall = 1.00（2/2）
- XSS：TP=3（XSS-01/02 及 POST 变体），FP=0，FN=0（XSS-05 属“CSP 阻断”预期为线索）→ Precision = 1.00，Recall = 1.00
- 负例（SQL-04 ×2、SQL-05、SQL-06、XSS-03、XSS-04、XSS-06）：高置信误报 0，Precision 分母 7
- 疑似线索单独统计：XSS-05（CSP）1 条，不计入准确率
- 未支持 / 失败：不支持上下文 0（本轮未覆盖），执行失败 0

> 以上为**本轮实测**统计；规则若再调整需重新跑同一固定用例集后再更新。

## 5. 自动化测试

命令：`.venv/Scripts/python.exe -m pytest -q` → **27 passed**

| 文件 | 覆盖 |
|---|---|
| `tests/integration/test_plugins_lab.py` | SQL 正反例、错误线索、参数化不确认、500 不确认、噪声基线抑制；XSS 编码/JSON/上下文 |
| `tests/integration/test_browser_lab.py` | 浏览器执行确认、CSP 阻断、编码不执行 |
| `tests/integration/test_xss_with_browser.py` | XSS-01/02(含 POST)/03/04/05/06 三档分级 |
| `tests/integration/test_api_flow.py` | 目标→任务→Worker→发现→报告全链路；未实现模块 unsupported；范围 400；取消；会话头脱敏 |
| `tests/integration/test_auto_login.py` | 自动发现登录（单页 / 门禁 / 严格拓扑 / 不同站点结构）、错误凭据必须失败 |
| `tests/integration/test_safety.py` | 副作用防护：写接口零调用、爬虫过滤、客户端拦截、模块状态聚合 |
| `tests/integration/test_sqli_contexts.py` | 数字参数被引号包裹、排序参数线索、时间盲注（开关）、修复页不误报 |
| `tests/integration/test_xss_contexts.py` | textarea/title/JSON 脚本块/事件属性/srcdoc、多处反射、DOM 线索、存储型、CSP 解析 |
| `tests/integration/test_api_extras.py` | 登录测试、复扫对比（新增/已修复/仍存在）、复核备注、批量复核 |
| `tests/integration/test_modules_extra.py` | 上传类型策略、CSRF 状态变更/恢复/SameSite、SSRF 回调与 OOB、引擎接线 |
| `tests/integration/test_spa_capture.py` | XHR/fetch 抓包、JSON 模板生成、URL 结构去重 |
| `tests/integration/test_importers.py` | OpenAPI / HAR 转请求模板、导入接口 |
| `tests/integration/test_authz.py` | 多账号解析、跨账号/匿名越权检出、受保护端点不误报 |

## 5.1 副作用防护验证

靶场新增 `POST /write/add|delete|role`、`GET /write/delete_get`、`POST /write/search`
与 `/writes/summary` 计数接口，用于断言“绝不应该发生的请求”确实没有发生。

| 用例 | 断言 |
|---|---|
| 爬虫过滤 | `/safety/demo` 上的写操作表单不进入探测范围；只读 GET 搜索保留 |
| 客户端拦截 | 对 `/write/add`、`/write/delete_get` 抛 `StateChangingBlocked`，计数保持 0 |
| 插件防线 | 硬塞写操作输入点也无法发出任何请求 |
| 引擎端到端 | 完整引擎跑 `/safety/demo`，写接口计数为 0，跳过项写入 `notes` |
| 显式放行 | `allowed_stateful_paths=["/write/search"]` 后 POST 只读查询正常测试 |
| 状态聚合 | 20 点完成 + 1 点不支持 → `partial`；全不支持 → `unsupported`；全完成 → `completed` |

## 6. 已知局限

1. 仅支持 SQLite 语法错误特征与 MySQL/PG/MSSQL/Oracle 常见特征；未做时间盲注。
2. 爬虫不执行 JavaScript，动态渲染的接口不会被发现。
3. XSS 仅覆盖 HTML 文本与带引号属性；script/URL 属性/模板表达式上下文记为不支持。
4. 布尔判断依赖“业务结果行数”与相似度阈值（0.98/0.995），极端动态页面需人工复核。
5. CSRF/上传/SSRF 尚未实现（占位插件明确返回 unsupported）。
6. 前端未做代码分包（单包约 1.1 MB，gzip 379 KB）。
7. 副作用判定基于路径/方法/字段名的启发式规则；若站点把写操作藏在无语义路径上，
   需要人工核对 `notes` 中被跳过的清单，或显式调整白名单。
8. DOM 型 XSS 只做“参数名出现在内联脚本”的启发式线索，不做运行时污点分析。
9. 存储型 XSS 需要显式开启并放行提交路径；回读地址默认用表单所在页。
10. 时间盲注受网络抖动影响，默认关闭；开启后单点会多花约 10~15 秒。
11. SSRF 回调只监听回环地址，当前仅对本地目标有效；远程目标需自建可公网访问的回调服务。
12. 上传与 CSRF 需要显式放行写路径，否则会被安全层拦截并记录。