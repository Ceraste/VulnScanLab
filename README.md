# VulnScanLab

基于插件化架构的 Web 常见漏洞扫描系统（毕业设计 / 授权研究用）。

> 所有扫描只能针对本地靶场或**明确授权**的目标。默认限速 2 请求/秒。

## 当前状态（五类检测已全部实现）

| 能力 | 状态 |
|---|---|
| SQL 注入：错误线索 + 多上下文布尔差异 + 时间盲注（可选） | 已实现 |
| 反射型 XSS：多反射点 + 13 种上下文 + 浏览器确认 | 已实现 |
| 存储型 XSS（显式开启）/ DOM 线索 | 已实现 |
| 文件上传：按业务允许类型判断校验缺陷，核实落地与可访问性，自动清理 | 已实现 |
| CSRF：缺失令牌 + 跨站来源下验证业务状态是否真的改变，并恢复原值 | 已实现 |
| SSRF：受控回调 + 探测编号关联（仅回环目标，见局限） | 已实现 |
| 动态爬虫：Playwright 渲染 + XHR/fetch 抓包 + URL 结构去重 | 已实现 |
| 接口导入：OpenAPI / HAR → 请求模板 | 已实现 |
| DOM 型 XSS：innerHTML/document.write/eval/location Sink Hook | 已实现 |
| 自动登录（门禁 + 表单）与会话失效刷新 | 已实现 |
| 任务、结果、证据、HTML 报告、复扫对比 | 已实现 |
| Vue 3 + Element Plus 前端（登录测试 / 复扫对比 / 复核备注 / 证据对照） | 已实现 |

检测覆盖面：

- **SQL**：数字后缀、数字 OR、字符串 AND（`-- ` / `#` 两种注释）、字符串 OR、引号包裹数字；
  支持 `id='{id}'` 这种「数字参数但字符串上下文」；排序/分页参数额外做表达式探测并标注线索；
  国产库（达梦/金仓/高斯/OceanBase/TiDB）与 JVM/.NET 驱动报错特征；可选时间盲注。
- **XSS**：HTML 文本、双/单引号属性、无引号属性、事件属性、`<script>`、JSON 脚本块、
  HTML 注释、URL 属性、`<textarea>`、`<title>`、`srcdoc`；同一参数多处反射会逐点验证。
- **上传**：允许类型基线上传 → 不允许类型探测 → 结果地址回读核对 → 清理；
  结论区分「被接受」与「已落地可访问」。
- **CSRF**：读取状态 → 去掉令牌 + 跨站 Origin 提交 → 复查状态 → 恢复；
  仅状态真的改变才确认。
- **SSRF**：为每个探测生成独立 token，目标访问回调则记录来源与 UA；
  不使用浏览器，避免浏览器自行加载造成误判。支持本地回调与外部反连平台（`limits.oob`）。
- **DOM XSS**：在内联脚本中 Hook `innerHTML`/`document.write`/`eval`/`location`，
  看到标记真正流入 Sink 才升级为确认，并尝试构造执行 payload。

### 三类新模块的配置

新模块不是“勾上就跑”，需要提供业务前提（配置随任务 `limits` 传入；前端「发起扫描」里有
“高级配置（JSON）”可直接粘贴）：

```json
{
  "upload": {
    "allowed_extensions": [".png", ".pdf"],
    "blocked_extensions": [".php", ".jsp"],
    "result_url_template": "https://target/uploads/{name}",
    "cleanup_url_template": "https://target/file/delete?name={name}"
  }
}
```

```json
{
  "csrf": {
    "read_url": "https://target/account",
    "probe_field": "email",
    "probe_value_template": "vs-{token}@example.test",
    "restore_value": "original@example.test",
    "token_field": "csrf_token",
    "origin": "https://evil.example"
  }
}
```

```json
{ "ssrf_wait_seconds": 3 }
```

注意：

- 上传与 CSRF 都需要向写接口发请求，**必须**在 `allowed_stateful_paths` 中放行对应路径，
  否则安全层会拦截并在任务备注里记录；
- 上传接口通常不会被爬虫采集（路径含 `upload`），需要在内联请求模板里显式提供；
- SSRF 回调只监听回环地址，**仅对本地/回环目标有效**；远程目标需要可公网访问的回调服务。

## 健壮性设计（第二轮）

针对真实目标测试暴露的问题，补齐以下能力：

| 问题 | 处理 |
|---|---|
| 系统代理污染导致所有 HTTPS 握手失败 | HTTP 客户端与 Playwright 一律 `trust_env=False`；代理只能显式配置 `limits.proxy` |
| 遇到 `/gate → /login` 多级跳转，爬虫跟丢 | `limits.login` 配置化自动登录；爬虫跳过登录页 |
| 会话中途失效被当成“无漏洞” | 检测重定向到登录页 / 401 → 自动重建会话并重试该输入点；仍失败则记录 `auth_status=expired` 并终止 |
| 429 限流 / 瞬时 500 / 网络抖动 | 指数退避重试；429 时自动降低速率，恢复后逐步回升 |
| 单个坏输入点拖垮整轮 | 基线失败只影响该点；连续失败达阈值才提前终止并显式记录 |
| 布尔判断在空结果集上误判 | 基线业务行数为 0 时不做布尔判定，标记“无法可靠判断” |
| apex/www、任意端口跳转被判出范围 | 主机匹配支持 `*.domain` 与前缀等价，端口可置空 |
| XSS 仅覆盖 HTML 文本与属性 | 新增 script 块、注释、URL 属性（javascript:）上下文，含交互触发验证 |

## 目录

```
backend/app/
  api/routes.py          # REST 接口
  models.py              # ORM：targets / scan_tasks / request_templates / module_runs / findings / evidence
  schemas.py             # 请求与响应结构
  db.py / config.py      # SQLite + 默认限制
  repository.py          # 引擎结果落库
  worker.py              # 独立扫描 Worker（单消费者，心跳、取消、中断识别）
  reports/renderer.py    # Jinja2 自动转义报告
  scanner/
    models.py            # RequestTemplate / ParameterRef / FindingRecord / EvidenceRecord / PluginResult / ScanContext
    http_client.py       # 会话、范围、限速、预算、取消、脱敏
    crawler.py           # 链接与表单采集
    baseline.py          # 基线采样、规范化、业务行数、相似度
    mutate.py            # 单参数变异（保持其他字段不变）
    browser.py           # Playwright 绑定回调验证
    engine.py            # 调度、去重、进度、收尾
    plugins/             # base + sqli / xss / upload / csrf / ssrf
lab/app.py               # 本地靶场（SQL/XSS 正反例）
frontend/                # Vue 3 + Element Plus
tests/                   # pytest（插件、浏览器、API 端到端）
```

## 安装

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r backend/requirements.txt
.venv/Scripts/python -m playwright install chromium
cd frontend && npm install
```

## 运行（三进程）

```bash
# 1) 靶场
.venv/Scripts/python -m uvicorn lab.app:app --port 5000

# 2) API + 前端（默认 8010：8000 常被其它程序占用）
cd backend && ../.venv/Scripts/python -m uvicorn app.main:app --port 8010

# 3) Worker（串行执行任务）
cd backend && ../.venv/Scripts/python -m app.worker
```

Windows 脚本：

```bat
scripts\start_all.bat    :: 启动 靶场5000 + API8010 + Worker（各开一个窗口）
scripts\stop_all.bat     :: 停止本项目进程并释放 5000 / 8010
scripts\reset_data.bat   :: 恢复“初次使用”：停服务 + 清空数据库、报告、截图、侦察缓存
```

`reset_data` 只清扫描系统自己的数据，**不动** `lab/lab.db`（那是被扫描目标的数据）。
需要先停服务，脚本默认会自动调用停止脚本；只有数据库想保留报告时用 `--keep-artifacts`。

`stop_all.bat` 只处理属于本项目的进程：按端口找到监听进程后，沿父进程链确认命令行含
`vuln-system`。venv 的 `python.exe` 会派生一个不带项目路径的子进程，真正的 socket 在
子进程上，所以必须看父链——这也保证了机器上其它占用同端口的程序（例如 8000 上的
PaperWatch）只会被提示、不会被杀。

需要释放额外端口时：

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\stop_all.ps1 -Ports 5000,8010,8020
```

前端开发模式：

```bash
cd frontend && npm run dev     # http://127.0.0.1:5173，/api 已代理到 8000
cd frontend && npm run build   # 产物挂载到 http://127.0.0.1:8000/app/
```

## 副作用防护（重要）

注入探测会向目标发送大量变异请求。如果打到写接口上，`AND 1=1` 就是一次真实写入。
扫描器曾因此在授权靶场上新增记录、删除员工、修改角色。现在默认**只探测幂等、无副作用的请求**，
分为三道防线：

| 层 | 位置 | 行为 |
|---|---|---|
| 1 | `scanner/crawler.py` | 表单/链接在进入探测范围前先分类；写操作直接跳过并记录原因 |
| 2 | `scanner/engine.py` | 组装输入点时再判一次（覆盖内联模板），并过滤模块不支持的参数位置 |
| 3 | `scanner/http_client.py` | 发送前最后拦截，抛 `StateChangingBlocked`，请求根本不会发出 |

判定依据（`scanner/safety.py`）：

- 路径含 `add/create/save/update/edit/delete/remove/upload/role/password/logout/...` → 拒绝；
- 非 `GET/HEAD/OPTIONS` → 默认拒绝；
- 字段名含 `password/token/amount/salary/file/...` → 拒绝。

确实需要测一个**只读的 POST 查询接口**时，显式放行：

```bash
... --allow-path /search --allow-path /api/query
```

`--allow-stateful` 会放行全部写操作，只在可回滚的靶场使用。

可选检测开关（任务 `limits`）：

| 键 | 默认 | 说明 |
|---|---|---|
| `sqli_time_based` | false | 时间盲注，用于真假响应完全一致的页面；会显著变慢 |
| `sqli_time_delay` | 3 | 盲注延迟秒数 |
| `sqli_max_styles` | 3 | 每个参数最多尝试几种布尔 payload 风格 |
| `xss_stored` | false | 存储型 XSS（提交→回读→浏览器验证），需同时放行提交路径 |
| `xss_stored_read_path` | 空 | 回读地址，默认用表单所在页 |
| `upload` | 空 | 上传策略：allowed/blocked_extensions、result/cleanup 模板 |
| `csrf` | 空 | CSRF 配置：read_url、probe_field、token_field、origin |
| `ssrf_wait_seconds` | 3 | SSRF 等待回调的时间 |
| `oob` | 空 | 外部反连平台：`{"base_url": "...", "poll_url": "..."}`，用于远程 SSRF |
| `xss_dom` | true | 是否用浏览器 Sink Hook 验证 DOM 型 XSS |
| `csrf.cookie_samesite` | 自动检测 | `lax`/`strict` 时跨站场景不可利用，降级为线索 |
| `allow_stateful` | false | 允许探测写操作 |
| `allowed_stateful_paths` | [] | 写路径白名单（前缀匹配） |

被跳过的请求会写入任务的 `notes` 字段，并显示在 HTML 报告的「覆盖范围说明」里，
因此“没扫到”和“没有漏洞”是两件事。

## 多账号与越权检测（authz）

一个任务可以配置多个测试账号：主账号用于采集与常规检测，其余账号（低权限或匿名）
用于对**只读接口**做越权比对。配置放在任务 `limits.accounts`：

```json
{
  "accounts": [
    {"name": "admin", "username": "admin",    "password": "Admin123!", "level": "high"},
    {"name": "staff", "username": "zhangsan", "password": "Zhang123!", "level": "low"}
  ],
  "authz": {"max_endpoints": 20, "similarity_threshold": 0.95}
}
```

界面上：在「发起扫描 → 认证」里点 **+ 添加账号**，每个账号选择 **高 / 中 / 低** 权限；
模块里勾选 **越权访问（authz）**。界面当前只做账号之间的越权比对，
未授权（匿名）访问检测未开放。
凭据只随任务提交，不会保存在目标上。CLI 等价写法：

```bash
scripts/... --module sqli,xss,authz   --account staff:zhangsan:Zhang123!   --account-anon anon
```

权限规则：**权限最高的账号作为主账号**（用于采集与常规检测）；
只有权限更低的账号（以及勾选的匿名身份）参与越权比对，同级账号不比对。

判定逻辑（只读、无写操作）：

1. 只挑**敏感端点**比对：路径含 `admin/manage/user/role/order/report...`，
   或查询参数带对象 ID（`id/uid/order_id/employee_id...`）。
   公告、文件列表这类公共页面不纳入，避免误报。
2. 主账号访问该端点，得到 200 与业务内容；
3. 用每个附加账号（或匿名）重放同一端点；
4. 若同样返回 200、正文与主账号高度相似（默认 ≥0.95，字符级相似度）、且不是登录页：
   - 低权限账号 → `authz.cross_account_access`（medium）
   - （匿名身份能力保留在 API 层，界面未开放）
5. 返回 302/401/403、或落到登录页的端点视为已保护，不报告。

限制：只比对 GET 端点；阈值与端点数量可配置；次级账号登录失败会记录在任务备注里。

## 扫描需要登录的目标（无需站点配置）

只给 URL 和账号，登录表单由扫描器自动发现：

```bash
# 公开站点，无登录
.venv/Scripts/python.exe scripts/scan_authorized_target.py --base-url https://target.example

# 有登录的站点：自动找登录页、识别字段名、提交、验证
.venv/Scripts/python.exe scripts/scan_authorized_target.py --base-url https://target.example \
  --username admin --password 'Passw0rd!'

# 有邀请码/验证码等额外字段的门禁：当作额外登录字段
.venv/Scripts/python.exe scripts/scan_authorized_target.py --base-url https://target.example \
  --username admin --password 'Passw0rd!' --extra-field invite_code=XXXX

# 前端渲染的 SPA 站点
... --render-js
```

**不依赖任何站点路径清单。** 自动发现的流程是通用的：

1. 访问入口，跟随重定向；
2. 入口没有表单时，广度有限地跟随同源链接 + 常见登录路径，找“含密码框的页面”；
3. 找到密码框 → 按字段名语义（user/name/account/login/email … 与 pass/pwd/secret）填值，
   其余字段（hidden token、额外字段）保留原值或取配置；
4. 不含密码框的表单（邀请码门禁）→ 用 `extra_fields` 填，提交后重新从入口找；
5. 提交后必须**真的进到业务页**才算成功：命中通用失败特征、或仍返回登录表单，都判失败；
6. 全站没有登录表单 → 视为“无需登录”，不阻塞扫描。

字段名和路径都不写死，所以换靶场不用改配置。显式 `steps` 仍保留，作为极端情况的兜底。

## 测试

```bash
.venv/Scripts/python -m pytest -q     # 96 passed
```

- `tests/integration/test_plugins_lab.py`：SQL/XSS 正反例（含编码反射、JSON 反射、CSP、随机噪声、5xx）
- `tests/integration/test_browser_lab.py`：浏览器确认执行 / CSP 阻断 / 编码不执行
- `tests/integration/test_xss_with_browser.py`：XSS 六类分级（含 POST 表单）
- `tests/integration/test_robustness.py`：自动登录、会话刷新、429 退避、瞬时错误重试、范围通配、新 XSS 上下文
- `tests/integration/test_api_flow.py`：API→Worker→发现→报告全链路、未实现模块、取消、认证失败、报告脱敏

## 关键设计点

1. **反射不等于 XSS**：仅确认“当前页面/框架中出现本次唯一标记的绑定回调”。未执行时记录为线索并附原因（编码、CSP、上下文不支持、超时）。
2. **错误不等于注入**：数据库错误、单次 500、响应变短都只是线索；高置信需要两组真假条件交错执行 + 各自重复采样一致 + 真条件回到基线业务结果数。
3. **回显归一化**：真假响应都把各自 payload 替换为 `<INJ>`，避免“输入文字不同”被误判为“查询行为不同”。
4. **范围约束**：HTTP 重定向逐跳校验，浏览器 route 拦截出范围请求；出范围直接拒绝。
5. **不伪造结果**：未实现模块、无输入点、预算耗尽、Worker 中断分别记录；不会显示为“无漏洞”。
6. **认证信息脱敏**：Cookie/Authorization 只在任务执行时使用；API 响应、日志、报告均为脱敏值。

## 后续（第 2–4 周）

- 第 2 周：文件上传（类型策略校验 + 保存/读取核实 + 清理）、CSRF（跨站真实浏览器请求 + 业务状态变化）
- 第 3 周：SSRF（受控回调服务 + 探测编号关联）、复扫对比
- 第 4 周：冻结版本、实验统计（TP/FP/FN、Precision/Recall）、报告与演示材料