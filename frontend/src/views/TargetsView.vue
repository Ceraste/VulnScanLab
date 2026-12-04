<template>
  <div>
    <el-card shadow="never">
      <template #header>
        <div class="card-head">
          <span>目标与允许范围</span>
          <el-button type="primary" @click="openCreate">添加目标</el-button>
        </div>
      </template>
      <el-table :data="targets" v-loading="loading" empty-text="暂无目标">
        <el-table-column prop="name" label="名称" min-width="140" />
        <el-table-column prop="base_url" label="基础 URL" min-width="240" show-overflow-tooltip />
        <el-table-column label="允许主机" min-width="180">
          <template #default="{ row }">
            <span v-for="(h, i) in row.allowed_hosts" :key="i" class="host">
              {{ h.host }}<template v-if="h.port">:{{ h.port }}</template>
            </span>
          </template>
        </el-table-column>
        <el-table-column label="会话头" min-width="130">
          <template #default="{ row }">
            <el-tag v-if="row.session_header_names.length" size="small" type="info">
              {{ row.session_header_names.join(', ') }}
            </el-tag>
            <span v-else class="muted">未配置</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openTask(row)">发起扫描</el-button>
            <el-button link type="danger" @click="remove(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <!-- 目标 -->
    <el-dialog v-model="createVisible" title="添加目标" width="640px">
      <el-form :model="form" label-width="130px">
        <el-form-item label="名称">
          <el-input v-model="form.name" placeholder="本地靶场" />
        </el-form-item>
        <el-form-item label="基础 URL" required>
          <el-input v-model="form.base_url" placeholder="http://127.0.0.1:5000/" />
        </el-form-item>
        <el-form-item label="允许主机">
          <el-input v-model="hostsRaw" placeholder="127.0.0.1:5000, *.example.com（端口可留空）" />
          <div class="hint">格式 host 或 host:port，逗号分隔；留空则自动使用基础 URL 的主机</div>
        </el-form-item>
        <el-form-item label="允许路径前缀">
          <el-input v-model="prefixesRaw" placeholder="/" />
        </el-form-item>
        <el-form-item label="会话请求头">
          <el-input v-model="headersRaw" type="textarea" :rows="3"
                    placeholder='JSON，例如 {"Cookie": "session=..."}' />
        </el-form-item>
        <el-form-item label="限速（req/s）">
          <el-input-number v-model="form.max_requests_per_second" :min="0.5" :step="0.5" :precision="1" />
        </el-form-item>
        <el-form-item label="校验 TLS">
          <el-switch v-model="form.verify_tls" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submit">保存</el-button>
      </template>
    </el-dialog>

    <!-- 任务 -->
    <el-dialog v-model="taskVisible" title="发起扫描" width="820px">
      <el-form label-width="120px">
        <el-form-item label="目标">
          <span>{{ taskTarget?.name }} · <code>{{ taskTarget?.base_url }}</code></span>
        </el-form-item>
        <el-form-item label="模块">
          <el-checkbox-group v-model="taskModules">
            <el-checkbox v-for="p in plugins" :key="p.name" :value="p.name" :disabled="!p.implemented">
              {{ p.title }}<span v-if="!p.implemented" class="muted">（未实现）</span>
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="入口 URL">
          <el-input v-model="taskEntry" type="textarea" :rows="2"
                    placeholder="留空使用基础 URL；多个用换行分隔" />
        </el-form-item>

        <el-divider content-position="left">
          认证（可选）
          <el-tag size="small" type="info" class="divider-tip">自动识别登录表单</el-tag>
        </el-divider>

        <div class="account-head">
          <span class="col-name">名称</span>
          <span class="col-user">用户名</span>
          <span class="col-pass">密码</span>
          <span class="col-level">权限</span>
          <span class="col-op"></span>
        </div>
        <div v-for="(acc, idx) in taskAccounts" :key="idx" class="account-row">
          <el-input v-model="acc.name" placeholder="admin" class="col-name" />
          <el-input v-model="acc.username" placeholder="用户名" autocomplete="off" class="col-user" />
          <el-input v-model="acc.password" type="password" show-password placeholder="密码"
                    autocomplete="off" class="col-pass" />
          <el-select v-model="acc.level" class="col-level">
            <el-option label="高" value="high" />
            <el-option label="中" value="medium" />
            <el-option label="低" value="low" />
          </el-select>
          <span class="col-op">
            <el-button link type="danger" :disabled="taskAccounts.length === 1"
                       @click="removeAccount(idx)">删除</el-button>
          </span>
        </div>

        <div class="account-actions">
          <el-button size="small" @click="addAccount">+ 添加账号</el-button>
          <el-button size="small" :loading="authTesting" @click="testLogins">测试登录</el-button>
        </div>
        <div v-for="(res, idx) in authResults" :key="'res' + idx"
             class="auth-result" :class="res.ok ? 'ok' : 'fail'">
          {{ res.name }}：{{ res.ok ? '登录成功（' + (res.cookie_names || []).join(', ') + '）' : res.detail }}
        </div>
        <div v-if="taskModules.includes('authz') && !authzReady" class="hint wide warn">
          越权检测需要「一个较高权限账号 + 一个更低权限账号」：请至少添加两个账号，
          并设置一高一低两种权限。
        </div>
        <div v-if="authzReady && !taskModules.includes('authz')" class="hint wide">
          已具备越权检测条件（存在不同权限等级），勾选模块「越权访问」即可启用。
        </div>

        <el-divider content-position="left">采集与限速</el-divider>
        <el-form-item label="爬取深度">
          <el-input-number v-model="taskLimits.depth" :min="0" :max="5" />
          <span class="hint">最多页数</span>
          <el-input-number v-model="taskLimits.maxPages" :min="1" :max="200" />
        </el-form-item>
        <el-form-item label="请求预算">
          <el-input-number v-model="taskLimits.budget" :min="50" :max="20000" :step="50" />
          <span class="hint">速率</span>
          <el-input-number v-model="taskLimits.rate" :min="0.5" :max="50" :step="0.5" :precision="1" />
        </el-form-item>
        <el-form-item label="代理">
          <el-input v-model="taskLimits.proxy" placeholder="http://127.0.0.1:8080（留空则不用代理）" />
        </el-form-item>

        <el-divider content-position="left">副作用控制</el-divider>
        <el-form-item label="放行的写路径">
          <el-input v-model="taskLimits.allowPaths" placeholder="/search, /api/query（只读的 POST 接口）" />
        </el-form-item>
        <el-form-item label="允许写操作">
          <el-switch v-model="taskLimits.allowStateful" />
          <span class="hint danger">危险：会向增删改接口发探测请求，仅用于可回滚靶场</span>
        </el-form-item>

        <el-divider content-position="left">模块高级选项（可选）</el-divider>
        <el-collapse>
          <el-collapse-item title="按需展开：时间盲注 / DOM / 上传策略 / CSRF / SSRF / 越权阈值" name="adv">
            <template v-if="taskModules.includes('sqli')">
              <div class="opt-title">SQL 注入</div>
              <el-form-item label="时间盲注">
                <el-switch v-model="taskOpts.sqliTimeBased" />
                <span class="hint">延迟秒数</span>
                <el-input-number v-model="taskOpts.sqliTimeDelay" :min="1" :max="10" />
              </el-form-item>
            </template>

            <template v-if="taskModules.includes('xss')">
              <div class="opt-title">XSS</div>
              <el-form-item label="DOM 运行时验证">
                <el-switch v-model="taskOpts.xssDom" />
                <span class="hint">Hook innerHTML / document.write / eval / location</span>
              </el-form-item>
              <el-form-item label="存储型检测">
                <el-switch v-model="taskOpts.xssStored" />
                <el-input v-model="taskOpts.xssStoredRead" placeholder="回读地址（留空用表单所在页）"
                          class="opt-grow" />
              </el-form-item>
            </template>

            <template v-if="taskModules.includes('upload')">
              <div class="opt-title">文件上传（必须填写“允许类型”）</div>
              <el-form-item label="允许类型">
                <el-input v-model="taskOpts.uploadAllowed" placeholder=".png, .pdf" />
              </el-form-item>
              <el-form-item label="不允许类型">
                <el-input v-model="taskOpts.uploadBlocked" placeholder=".php, .jsp（留空用内置列表）" />
              </el-form-item>
              <el-form-item label="结果地址模板">
                <el-input v-model="taskOpts.uploadResult" placeholder="/uploads/{name}" />
              </el-form-item>
              <el-form-item label="清理地址模板">
                <el-input v-model="taskOpts.uploadCleanup" placeholder="/file/delete?name={name}" />
              </el-form-item>
            </template>

            <template v-if="taskModules.includes('csrf')">
              <div class="opt-title">CSRF（需填写状态页与探针字段）</div>
              <el-form-item label="状态页地址">
                <el-input v-model="taskOpts.csrfRead" placeholder="https://target/account" />
              </el-form-item>
              <el-form-item label="探针字段">
                <el-input v-model="taskOpts.csrfProbe" placeholder="email" />
              </el-form-item>
              <el-form-item label="令牌字段">
                <el-input v-model="taskOpts.csrfToken" placeholder="csrf_token（可留空）" />
              </el-form-item>
              <el-form-item label="SameSite">
                <el-select v-model="taskOpts.csrfSameSite" clearable placeholder="自动检测" style="width:180px">
                  <el-option label="Lax（跨站不带 Cookie）" value="lax" />
                  <el-option label="Strict" value="strict" />
                  <el-option label="None" value="none" />
                </el-select>
              </el-form-item>
            </template>

            <template v-if="taskModules.includes('ssrf')">
              <div class="opt-title">SSRF</div>
              <el-form-item label="等待回调（秒）">
                <el-input-number v-model="taskOpts.ssrfWait" :min="1" :max="15" />
              </el-form-item>
              <el-form-item label="反连地址">
                <el-input v-model="taskOpts.oobBase" placeholder="https://your-oob.example（远程目标需要）" />
              </el-form-item>
              <el-form-item label="轮询地址">
                <el-input v-model="taskOpts.oobPoll" placeholder="https://your-oob.example/poll?token={token}" />
              </el-form-item>
            </template>

            <template v-if="taskModules.includes('authz')">
              <div class="opt-title">越权访问</div>
              <el-form-item label="最多端点">
                <el-input-number v-model="taskOpts.authzMax" :min="1" :max="100" />
              </el-form-item>
              <el-form-item label="相似度阈值">
                <el-input-number v-model="taskOpts.authzThreshold" :min="0.5" :max="1"
                                 :step="0.01" :precision="2" />
                <span class="hint">越高越严格（默认 0.95）</span>
              </el-form-item>
            </template>

            <el-form-item v-if="taskModules.includes('authz')" label="自定义路径">
              <el-input v-model="taskOpts.authzPaths" placeholder="仅比对这些前缀，逗号分隔（可留空）" />
            </el-form-item>
          </el-collapse-item>
        </el-collapse>
      </el-form>
      <template #footer>
        <el-button @click="taskVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitTask">创建任务</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { useRouter } from 'vue-router'
import api from '../api'

const router = useRouter()
const targets = ref([])
const plugins = ref([])
const loading = ref(false)
const saving = ref(false)
const createVisible = ref(false)
const taskVisible = ref(false)
const taskTarget = ref(null)
const taskModules = ref(['sqli', 'xss'])
const taskEntry = ref('')
const authTesting = ref(false)
const authResults = ref([])

const form = reactive({
  name: '',
  base_url: 'http://127.0.0.1:5000/',
  max_requests_per_second: null,
  verify_tls: true,
})
const hostsRaw = ref('127.0.0.1:5000')
const prefixesRaw = ref('/')
const headersRaw = ref('')

// 认证：多账号
const taskAccounts = ref([{ name: 'primary', username: '', password: '', level: 'high' }])

const taskLimits = reactive({
  depth: 2, maxPages: 30, budget: 800, rate: 2, proxy: '',
  allowPaths: '', allowStateful: false,
})

const taskOpts = reactive({
  sqliTimeBased: false, sqliTimeDelay: 3,
  xssDom: true, xssStored: false, xssStoredRead: '',
  uploadAllowed: '', uploadBlocked: '', uploadResult: '', uploadCleanup: '',
  csrfRead: '', csrfProbe: '', csrfToken: '', csrfSameSite: '',
  ssrfWait: 3, oobBase: '', oobPoll: '',
  authzMax: 20, authzThreshold: 0.95, authzPaths: '',
})

const validAccounts = computed(() =>
  taskAccounts.value.filter((a) => a.username && a.password))

// 越权检测需要“较高权限 + 更低权限”两个身份
const authzReady = computed(() => {
  const levels = validAccounts.value.map((a) => a.level)
  if (!levels.length) return false
  const order = { high: 3, medium: 2, low: 1 }
  const top = Math.max(...levels.map((l) => order[l] || 0))
  return levels.some((l) => (order[l] || 0) < top)
})

function fmt(v) { return v ? new Date(v + 'Z').toLocaleString() : '-' }

function splitList(text) {
  return (text || '').split(',').map((s) => s.trim()).filter(Boolean)
}

async function load() {
  loading.value = true
  try {
    targets.value = await api.listTargets()
    plugins.value = await api.listPlugins()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  } finally {
    loading.value = false
  }
}

function openCreate() { createVisible.value = true }

async function submit() {
  saving.value = true
  try {
    const hosts = hostsRaw.value.split(',').map((s) => s.trim()).filter(Boolean).map((entry) => {
      const [host, port] = entry.split(':')
      return { host, port: port ? Number(port) : null }
    })
    let headers = {}
    if (headersRaw.value.trim()) headers = JSON.parse(headersRaw.value)
    await api.createTarget({
      name: form.name,
      base_url: form.base_url,
      allowed_hosts: hosts,
      allowed_path_prefixes: prefixesRaw.value.split(',').map((s) => s.trim()).filter(Boolean),
      max_requests_per_second: form.max_requests_per_second || null,
      session_headers: headers,
      verify_tls: form.verify_tls,
    })
    ElMessage.success('目标已创建')
    createVisible.value = false
    await load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  } finally {
    saving.value = false
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(`删除目标 ${row.name} 及其任务？`, '确认', { type: 'warning' })
    await api.deleteTarget(row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

function openTask(row) {
  taskTarget.value = row
  authResults.value = []
  taskVisible.value = true
}

function addAccount() {
  taskAccounts.value.push({ name: `account${taskAccounts.value.length + 1}`,
                            username: '', password: '', level: 'low' })
}

function removeAccount(idx) {
  if (taskAccounts.value.length === 1) return
  taskAccounts.value.splice(idx, 1)
}

function buildAccounts() {
  const out = []
  taskAccounts.value.forEach((acc) => {
    if (!acc.username || !acc.password) return
    out.push({
      name: acc.name || acc.username,
      username: acc.username,
      password: acc.password,
      level: acc.level || 'low',
    })
  })
  return out
}

async function testLogins() {
  if (!taskTarget.value) return
  authTesting.value = true
  authResults.value = []
  try {
    const real = validAccounts.value
    if (!real.length) {
      ElMessage.warning('请先填写至少一个账号的用户名和密码')
      return
    }
    for (const acc of real) {
      try {
        const res = await api.authTest(taskTarget.value.id, {
          username: acc.username,
          password: acc.password,
        })
        authResults.value.push({ name: acc.name || acc.username, ...res })
      } catch (e) {
        authResults.value.push({ name: acc.name || acc.username, ok: false,
                                 detail: e?.response?.data?.detail || e.message })
      }
    }
  } finally {
    authTesting.value = false
  }
}

function buildLimits() {
  const limits = {
    request_budget: taskLimits.budget,
    rate_per_second: taskLimits.rate,
    crawl_depth: taskLimits.depth,
    crawl_max_pages: taskLimits.maxPages,
  }
  if (taskLimits.proxy.trim()) limits.proxy = taskLimits.proxy.trim()
  const allowPaths = splitList(taskLimits.allowPaths)
  if (allowPaths.length) limits.allowed_stateful_paths = allowPaths
  if (taskLimits.allowStateful) limits.allow_stateful = true

  const accounts = buildAccounts()
  if (accounts.length) limits.accounts = accounts

  if (taskModules.value.includes('sqli') && taskOpts.sqliTimeBased) {
    limits.sqli_time_based = true
    limits.sqli_time_delay = taskOpts.sqliTimeDelay
  }
  if (taskModules.value.includes('xss')) {
    limits.xss_dom = taskOpts.xssDom
    if (taskOpts.xssStored) {
      limits.xss_stored = true
      if (taskOpts.xssStoredRead.trim()) limits.xss_stored_read_path = taskOpts.xssStoredRead.trim()
    }
  }
  if (taskModules.value.includes('upload') && taskOpts.uploadAllowed.trim()) {
    limits.upload = {
      allowed_extensions: splitList(taskOpts.uploadAllowed),
      blocked_extensions: splitList(taskOpts.uploadBlocked),
      result_url_template: taskOpts.uploadResult.trim(),
      cleanup_url_template: taskOpts.uploadCleanup.trim(),
    }
  }
  if (taskModules.value.includes('csrf') && taskOpts.csrfRead.trim() && taskOpts.csrfProbe.trim()) {
    limits.csrf = {
      read_url: taskOpts.csrfRead.trim(),
      probe_field: taskOpts.csrfProbe.trim(),
      token_field: taskOpts.csrfToken.trim(),
      origin: 'https://evil.example',
    }
    if (taskOpts.csrfSameSite) limits.csrf.cookie_samesite = taskOpts.csrfSameSite
  }
  if (taskModules.value.includes('ssrf')) {
    limits.ssrf_wait_seconds = taskOpts.ssrfWait
    if (taskOpts.oobBase.trim()) {
      limits.oob = { base_url: taskOpts.oobBase.trim(), poll_url: taskOpts.oobPoll.trim() }
    }
  }
  if (taskModules.value.includes('authz')) {
    limits.authz = {
      max_endpoints: taskOpts.authzMax,
      similarity_threshold: taskOpts.authzThreshold,
    }
    const paths = splitList(taskOpts.authzPaths)
    if (paths.length) limits.authz.path_prefixes = paths
  }
  return limits
}

async function submitTask() {
  if (taskModules.value.includes('authz') && !authzReady.value) {
    ElMessage.warning('越权检测需要较高权限与更低权限两个账号')
    return
  }
  saving.value = true
  try {
    const entryUrls = taskEntry.value.split('\n').map((s) => s.trim()).filter(Boolean)
    const task = await api.createTask({
      target_id: taskTarget.value.id,
      modules: taskModules.value,
      ...(entryUrls.length ? { entry_urls: entryUrls } : {}),
      limits: buildLimits(),
    })
    ElMessage.success('任务已入队')
    taskVisible.value = false
    router.push(`/tasks/${task.id}`)
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.card-head { display: flex; justify-content: space-between; align-items: center; }
.host { display: inline-block; margin-right: 8px; font-family: Consolas, monospace; font-size: 12px; }
.muted { color: #909399; font-size: 12px; }
.hint { color: #909399; font-size: 12px; margin: 0 8px; }
.hint.danger { color: #d34b3f; }
.hint.wide { display: block; margin: 6px 0 0; line-height: 1.5; }
.hint.warn { color: #b54708; }
.divider-tip { margin-left: 8px; }
.auth-result { margin-left: 4px; font-size: 12px; }
.auth-result.ok { color: #2f9e5f; }
.auth-result.fail { color: #d34b3f; }
.account-head, .account-row { display: flex; gap: 8px; align-items: center; margin-bottom: 8px; }
.account-head { font-size: 12px; color: #909399; padding-left: 2px; }
.col-name { width: 120px; }
.col-user { width: 170px; }
.col-pass { width: 170px; }
.col-level { width: 100px; }
.col-op { width: 56px; }
.account-actions { display: flex; gap: 12px; align-items: center; margin: 4px 0 8px; }
.opt-title { font-size: 13px; font-weight: 600; color: #303133; margin: 8px 0 4px; }
.opt-grow { flex: 1; margin-left: 8px; }
</style>
