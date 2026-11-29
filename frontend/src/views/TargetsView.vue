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
    <el-dialog v-model="taskVisible" title="发起扫描" width="720px">
      <el-form label-width="130px">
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

        <el-divider content-position="left">认证（可选，自动发现登录表单）</el-divider>
        <el-form-item label="用户名">
          <el-input v-model="taskLogin.username" autocomplete="off" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input v-model="taskLogin.password" type="password" show-password autocomplete="off" />
        </el-form-item>
        <el-form-item label="额外字段">
          <el-input v-model="taskLogin.extraFields" placeholder="邀请码等，格式 invite_code=XXXX，多个用逗号分隔" />
        </el-form-item>
        <el-form-item>
          <el-button size="small" :loading="authTesting" @click="testLogin">测试登录</el-button>
          <span v-if="authResult" class="auth-result" :class="authResult.ok ? 'ok' : 'fail'">
            {{ authResult.ok ? '登录成功：' + authResult.cookie_names.join(', ') : authResult.detail }}
          </span>
        </el-form-item>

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
          <span class="hint danger">危险：会向增删改接口发探测请求，仅在可回滚靶场使用</span>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="taskVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitTask">创建任务</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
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
const authResult = ref(null)

const form = reactive({
  name: '',
  base_url: 'http://127.0.0.1:5000/',
  max_requests_per_second: null,
  verify_tls: true,
})
const hostsRaw = ref('127.0.0.1:5000')
const prefixesRaw = ref('/')
const headersRaw = ref('')

const taskLogin = reactive({ username: '', password: '', extraFields: '' })
const taskLimits = reactive({
  depth: 2, maxPages: 30, budget: 800, rate: 2, proxy: '',
  allowPaths: '', allowStateful: false,
})

function fmt(v) { return v ? new Date(v + 'Z').toLocaleString() : '-' }

function parseExtraFields() {
  const out = {}
  for (const item of (taskLogin.extraFields || '').split(',')) {
    if (!item.includes('=')) continue
    const [k, ...rest] = item.split('=')
    if (k.trim()) out[k.trim()] = rest.join('=').trim()
  }
  return out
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
  authResult.value = null
  taskVisible.value = true
}

async function testLogin() {
  if (!taskTarget.value) return
  authTesting.value = true
  authResult.value = null
  try {
    authResult.value = await api.authTest(taskTarget.value.id, {
      username: taskLogin.username,
      password: taskLogin.password,
      extra_fields: parseExtraFields(),
    })
  } catch (e) {
    authResult.value = { ok: false, detail: e?.response?.data?.detail || e.message }
  } finally {
    authTesting.value = false
  }
}

async function submitTask() {
  saving.value = true
  try {
    const limits = {
      request_budget: taskLimits.budget,
      rate_per_second: taskLimits.rate,
      crawl_depth: taskLimits.depth,
      crawl_max_pages: taskLimits.maxPages,
    }
    if (taskLimits.proxy.trim()) limits.proxy = taskLimits.proxy.trim()
    const allowPaths = taskLimits.allowPaths.split(',').map((s) => s.trim()).filter(Boolean)
    if (allowPaths.length) limits.allowed_stateful_paths = allowPaths
    if (taskLimits.allowStateful) limits.allow_stateful = true
    if (taskLogin.username && taskLogin.password) {
      limits.login = {
        auto_discover: true,
        username: taskLogin.username,
        password: taskLogin.password,
        extra_fields: parseExtraFields(),
      }
    }
    const entryUrls = taskEntry.value.split('\n').map((s) => s.trim()).filter(Boolean)
    const task = await api.createTask({
      target_id: taskTarget.value.id,
      modules: taskModules.value,
      ...(entryUrls.length ? { entry_urls: entryUrls } : {}),
      limits,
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
.auth-result { margin-left: 12px; font-size: 12px; }
.auth-result.ok { color: #2f9e5f; }
.auth-result.fail { color: #d34b3f; }
</style>