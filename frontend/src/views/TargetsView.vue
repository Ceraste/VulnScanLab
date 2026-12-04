<template>
  <div>
    <PageHeader title="目标管理" desc="登记被测站点与允许范围；扫描器的所有请求（含重定向与浏览器子请求）都会按此范围逐跳校验。">
      <template #actions>
        <el-input v-model="keyword" placeholder="搜索名称 / URL" :prefix-icon="Search" clearable class="search" />
        <el-button type="primary" :icon="Plus" @click="openCreate">添加目标</el-button>
      </template>
    </PageHeader>

    <div class="panel">
      <el-table :data="filtered" v-loading="loading" row-key="id">
        <template #empty>
          <el-empty description="还没有登记扫描目标" :image-size="80">
            <el-button type="primary" @click="openCreate">添加第一个目标</el-button>
          </el-empty>
        </template>
        <el-table-column label="目标" min-width="260">
          <template #default="{ row }">
            <div class="t-name">
              <div class="favicon">{{ (row.name || row.base_url).replace(/^https?:\/\//, '').slice(0, 1).toUpperCase() }}</div>
              <div class="grow">
                <div class="name">{{ row.name || '未命名目标' }}</div>
                <a :href="row.base_url" target="_blank" rel="noopener noreferrer" class="mono url ellipsis">{{ row.base_url }}</a>
                <div v-if="row.description" class="muted small ellipsis">{{ row.description }}</div>
              </div>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="允许范围" min-width="220">
          <template #default="{ row }">
            <div class="scope">
              <span v-for="(h, i) in row.allowed_hosts" :key="i" class="scope-chip host">
                {{ h.host }}<template v-if="h.port">:{{ h.port }}</template>
              </span>
              <span v-for="p in row.allowed_path_prefixes" :key="p" class="scope-chip path">{{ p }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="配置" min-width="180">
          <template #default="{ row }">
            <div class="cfg">
              <span><el-icon><Odometer /></el-icon>{{ row.max_requests_per_second ? row.max_requests_per_second + ' req/s' : '默认限速' }}</span>
              <span :class="row.verify_tls ? '' : 'c-warn'">
                <el-icon><Lock /></el-icon>{{ row.verify_tls ? '校验 TLS' : '不校验 TLS' }}
              </span>
              <span v-if="row.session_header_names.length">
                <el-icon><Key /></el-icon>{{ row.session_header_names.join(', ') }}
              </span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="任务" width="110" align="center">
          <template #default="{ row }">
            <el-button link type="primary" @click="$router.push({ path: '/tasks', query: { target: row.id } })">
              {{ taskCount[row.id] || 0 }} 个
            </el-button>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="170">
          <template #default="{ row }"><span class="small">{{ fmtTime(row.created_at) }}</span></template>
        </el-table-column>
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" size="small" plain :icon="Aim"
                       @click="$router.push({ path: '/scan/new', query: { target: row.id } })">扫描</el-button>
            <el-button size="small" text type="danger" :icon="Delete" @click="remove(row)" />
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 添加目标 -->
    <el-dialog v-model="createVisible" title="添加扫描目标" width="640px" :close-on-click-modal="false">
      <el-form ref="formRef" :model="form" :rules="rules" label-position="top">
        <el-row :gutter="16">
          <el-col :span="10">
            <el-form-item label="名称" prop="name">
              <el-input v-model="form.name" placeholder="本地靶场" />
            </el-form-item>
          </el-col>
          <el-col :span="14">
            <el-form-item label="基础 URL" prop="base_url">
              <el-input v-model="form.base_url" placeholder="http://127.0.0.1:5000/" @blur="autoHosts" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="描述">
          <el-input v-model="form.description" placeholder="可选：授权范围、负责人、测试窗口等" />
        </el-form-item>
        <el-form-item label="允许主机" prop="hosts">
          <el-input v-model="form.hosts" placeholder="127.0.0.1:5000, *.example.com" />
          <div class="hint">host 或 host:port，逗号分隔；支持 <code>*.domain</code>；留空则自动使用基础 URL 的主机</div>
        </el-form-item>
        <el-form-item label="允许路径前缀">
          <el-input v-model="form.prefixes" placeholder="/" />
        </el-form-item>
        <el-form-item label="会话请求头（JSON）" prop="headers">
          <el-input v-model="form.headers" type="textarea" :rows="3" class="mono-input"
                    placeholder='{"Cookie": "session=..."}' />
          <div class="hint">可选。推荐在发起扫描时填写账号让扫描器自动登录；此处的值保存后仅显示名称。</div>
        </el-form-item>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="限速（请求/秒）">
              <el-input-number v-model="form.max_requests_per_second" :min="0.5" :step="0.5" :precision="1"
                               placeholder="默认 2" class="full" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="校验 TLS 证书">
              <el-switch v-model="form.verify_tls" active-text="校验" inactive-text="跳过" inline-prompt />
            </el-form-item>
          </el-col>
        </el-row>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submit">保存目标</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Search, Aim, Delete, Odometer, Lock, Key } from '@element-plus/icons-vue'
import api from '../api'
import PageHeader from '../components/PageHeader.vue'
import { errMsg, fmtTime, splitList } from '../utils/format'

const route = useRoute()
const targets = ref([])
const tasks = ref([])
const loading = ref(false)
const saving = ref(false)
const keyword = ref('')
const createVisible = ref(false)
const formRef = ref()

const emptyForm = () => ({
  name: '', base_url: 'http://127.0.0.1:5000/', description: '',
  hosts: '127.0.0.1:5000', prefixes: '/', headers: '',
  max_requests_per_second: null, verify_tls: true,
})
const form = reactive(emptyForm())

const rules = {
  base_url: [
    { required: true, message: '请填写基础 URL', trigger: 'blur' },
    { pattern: /^https?:\/\/[^\s/]+/i, message: '需以 http:// 或 https:// 开头', trigger: 'blur' },
  ],
  hosts: [{
    trigger: 'blur',
    validator: (_, v, cb) => {
      const bad = splitList(v).find((e) => !/^(\*\.)?[\w.-]+(:\d{1,5})?$/.test(e))
      bad ? cb(new Error(`格式不正确：${bad}`)) : cb()
    },
  }],
  headers: [{
    trigger: 'blur',
    validator: (_, v, cb) => {
      if (!v || !v.trim()) return cb()
      try {
        const obj = JSON.parse(v)
        if (typeof obj !== 'object' || Array.isArray(obj)) throw new Error()
        cb()
      } catch (e) {
        cb(new Error('需要 JSON 对象，例如 {"Cookie": "a=b"}'))
      }
    },
  }],
}

const filtered = computed(() => {
  const k = keyword.value.trim().toLowerCase()
  if (!k) return targets.value
  return targets.value.filter((t) => `${t.name} ${t.base_url} ${t.description}`.toLowerCase().includes(k))
})

const taskCount = computed(() => {
  const map = {}
  for (const t of tasks.value) map[t.target_id] = (map[t.target_id] || 0) + 1
  return map
})

function autoHosts() {
  try {
    const u = new URL(form.base_url)
    const auto = u.port ? `${u.hostname}:${u.port}` : u.hostname
    if (!form.hosts.trim() || form.hosts === emptyForm().hosts) form.hosts = auto
  } catch (e) { /* 由校验规则提示 */ }
}

async function load() {
  loading.value = true
  try {
    const [tg, tk] = await Promise.all([api.listTargets(), api.listTasks().catch(() => [])])
    targets.value = tg
    tasks.value = tk
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    loading.value = false
  }
}

function openCreate() {
  Object.assign(form, emptyForm())
  createVisible.value = true
  setTimeout(() => formRef.value?.clearValidate(), 0)
}

async function submit() {
  const ok = await formRef.value.validate().catch(() => false)
  if (!ok) return
  saving.value = true
  try {
    const hosts = splitList(form.hosts).map((entry) => {
      const [host, port] = entry.split(':')
      return { host, port: port ? Number(port) : null }
    })
    await api.createTarget({
      name: form.name.trim(),
      base_url: form.base_url.trim(),
      description: form.description.trim(),
      allowed_hosts: hosts,
      allowed_path_prefixes: splitList(form.prefixes).length ? splitList(form.prefixes) : ['/'],
      max_requests_per_second: form.max_requests_per_second || null,
      session_headers: form.headers.trim() ? JSON.parse(form.headers) : {},
      verify_tls: form.verify_tls,
    })
    ElMessage.success('目标已创建')
    createVisible.value = false
    await load()
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    saving.value = false
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(
      `将删除目标「${row.name || row.base_url}」及其下 ${taskCount.value[row.id] || 0} 个任务、全部发现与证据，且无法恢复。`,
      '删除目标', { type: 'warning', confirmButtonText: '删除', confirmButtonClass: 'el-button--danger' })
    await api.deleteTarget(row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(errMsg(e))
  }
}

onMounted(async () => {
  await load()
  if (route.query.create) openCreate()
})
</script>

<style scoped>
.search { width: 240px; }
.t-name { display: flex; gap: 12px; align-items: center; }
.favicon {
  flex: 0 0 36px; height: 36px; border-radius: 9px; display: flex; align-items: center; justify-content: center;
  font-weight: 700; color: var(--vs-accent); background: var(--vs-accent-soft);
}
.name { font-weight: 600; }
.url { display: block; color: var(--vs-text-2); font-size: 12px; }
.scope { display: flex; flex-wrap: wrap; gap: 4px; }
.scope-chip { font-family: var(--vs-font-mono); font-size: 11.5px; padding: 1px 7px; border-radius: 4px; }
.scope-chip.host { background: var(--vs-accent-soft); color: var(--vs-accent); }
.scope-chip.path { background: var(--vs-surface-3); color: var(--vs-text-2); }
.cfg { display: flex; flex-direction: column; gap: 3px; font-size: 12px; color: var(--vs-text-2); }
.cfg span { display: inline-flex; align-items: center; gap: 5px; }
.c-warn { color: var(--el-color-warning); }
.hint { color: var(--vs-muted); font-size: 12px; margin-top: 4px; line-height: 1.5; }
.full { width: 100%; }
.mono-input :deep(textarea) { font-family: var(--vs-font-mono); font-size: 12.5px; }
</style>
