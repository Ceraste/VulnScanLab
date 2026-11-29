<template>
  <div v-if="task">
    <el-card shadow="never" class="head-card">
      <div class="head">
        <div>
          <div class="title">
            {{ task.target_name }}
            <el-tag :type="statusType(task.status)" size="small">{{ statusLabel(task.status) }}</el-tag>
            <el-tag size="small" type="info">{{ task.phase }}</el-tag>
          </div>
          <div class="mono sub">task {{ task.id }} · 模块 {{ task.modules.join(', ') }}</div>
        </div>
        <div class="actions">
          <el-button v-if="task.status === 'running'" type="warning" @click="cancel">取消</el-button>
          <el-button type="primary" @click="openReport">HTML 报告</el-button>
          <el-button @click="load">刷新</el-button>
        </div>
      </div>
      <el-row :gutter="12" class="stats">
        <el-col :span="4"><div class="stat"><div class="k">输入点进度</div>
          <div class="v">{{ task.input_point_done }}/{{ task.input_point_total }}</div></div></el-col>
        <el-col :span="4"><div class="stat"><div class="k">请求数</div><div class="v">{{ task.request_count }}</div></div></el-col>
        <el-col :span="4"><div class="stat"><div class="k">发现</div><div class="v">{{ task.finding_count }}</div></div></el-col>
        <el-col :span="6"><div class="stat"><div class="k">开始时间</div><div class="v small">{{ fmt(task.started_at) }}</div></div></el-col>
        <el-col :span="6"><div class="stat"><div class="k">结束时间</div><div class="v small">{{ fmt(task.finished_at) }}</div></div></el-col>
      </el-row>
      <el-alert v-if="task.error" :title="task.error" type="error" :closable="false" show-icon class="alert" />
      <el-alert v-if="task.auth_status === 'failed'" :title="`认证失败：${task.auth_detail}`"
                type="error" :closable="false" show-icon class="alert" />
      <el-alert v-if="task.notes" :title="`覆盖范围说明：${task.notes}`"
                type="info" :closable="false" show-icon class="alert" />
      <el-alert v-if="task.retry_count || task.throttled_count || task.session_refreshes"
                :title="`运行稳定性：重试 ${task.retry_count} 次 · 限流退避 ${task.throttled_count} 次 · 会话刷新 ${task.session_refreshes} 次`"
                type="info" :closable="false" class="alert" />
    </el-card>

    <el-card shadow="never" class="section">
      <template #header>模块执行情况</template>
      <el-table :data="task.module_runs" size="small" empty-text="尚无模块记录">
        <el-table-column prop="module" label="模块" width="100" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="moduleType(row.status)" size="small">{{ row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="points_total" label="输入点" width="90" />
        <el-table-column prop="points_done" label="完成" width="80" />
        <el-table-column prop="points_unsupported" label="不支持" width="90" />
        <el-table-column prop="requests_made" label="请求" width="80" />
        <el-table-column prop="findings_count" label="发现" width="80" />
        <el-table-column label="说明" min-width="260">
          <template #default="{ row }">
            <span class="note-text">{{ row.unsupported_reason || row.error || '-' }}</span>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card shadow="never" class="section">
      <template #header>
        <div class="card-head">
          <span>发现清单</span>
          <div class="filters">
            <el-radio-group v-model="filterStatus" size="small">
              <el-radio-button value="">全部</el-radio-button>
              <el-radio-button value="confirmed">已确认</el-radio-button>
              <el-radio-button value="lead">疑似线索</el-radio-button>
            </el-radio-group>
            <el-select v-model="filterReview" size="small" placeholder="复核状态" clearable style="width:120px">
              <el-option label="待复核" value="open" />
              <el-option label="已接受" value="accepted" />
              <el-option label="误报" value="rejected" />
            </el-select>
            <el-button size="small" :disabled="!selected.length" @click="batch('accepted')">批量接受</el-button>
            <el-button size="small" :disabled="!selected.length" @click="batch('rejected')">批量排除</el-button>
          </div>
        </div>
      </template>
      <el-table :data="filteredFindings" size="small" empty-text="暂无发现" @selection-change="onSelect">
        <el-table-column type="selection" width="42" />
        <el-table-column label="标题" min-width="240">
          <template #default="{ row }">
            <router-link :to="`/findings/${row.id}`">{{ row.title }}</router-link>
          </template>
        </el-table-column>
        <el-table-column prop="category" label="类别" width="70" />
        <el-table-column label="位置" min-width="170">
          <template #default="{ row }">
            <span class="mono">{{ row.method }} {{ row.parameter_location }}:{{ row.parameter_name }}</span>
          </template>
        </el-table-column>
        <el-table-column label="风险" width="80">
          <template #default="{ row }">
            <el-tag :type="sevType(row.severity)" size="small">{{ row.severity }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="confidence" label="置信度" width="80" />
        <el-table-column label="状态" width="90">
          <template #default="{ row }">
            <span :class="row.status === 'confirmed' ? 'st-confirmed' : 'st-lead'">{{ row.status }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="review_status" label="复核" width="85" />
      </el-table>
    </el-card>

    <el-card shadow="never" class="section">
      <template #header>
        <div class="card-head">
          <span>复扫对比</span>
          <div class="filters">
            <el-select v-model="compareTaskId" size="small" placeholder="选择历史任务" filterable style="width:240px">
              <el-option v-for="t in otherTasks" :key="t.id"
                         :label="`${t.id.slice(0, 8)} · ${t.target_name} · ${t.finding_count} 发现`"
                         :value="t.id" />
            </el-select>
            <el-button size="small" type="primary" :disabled="!compareTaskId" @click="runCompare">对比</el-button>
          </div>
        </div>
      </template>
      <div v-if="!compare" class="muted">选择另一个任务，按指纹比较“新增 / 已修复 / 仍存在”。</div>
      <template v-else>
        <el-row :gutter="12">
          <el-col :span="8">
            <div class="cmp-box new"><div class="k">新增 {{ compare.new.length }}</div>
              <div v-for="f in compare.new" :key="f.id" class="cmp-item">{{ f.title }}</div>
            </div>
          </el-col>
          <el-col :span="8">
            <div class="cmp-box fixed"><div class="k">已修复 {{ compare.fixed.length }}</div>
              <div v-for="f in compare.fixed" :key="f.id" class="cmp-item">{{ f.title }}</div>
            </div>
          </el-col>
          <el-col :span="8">
            <div class="cmp-box still"><div class="k">仍存在 {{ compare.still_present.length }}</div>
              <div v-for="f in compare.still_present" :key="f.id" class="cmp-item">{{ f.title }}</div>
            </div>
          </el-col>
        </el-row>
      </template>
    </el-card>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../api'

const props = defineProps({ id: String })
const task = ref(null)
const findings = ref([])
const filterStatus = ref('')
const filterReview = ref('')
const selected = ref([])
const otherTasks = ref([])
const compareTaskId = ref('')
const compare = ref(null)
let timer = null

const filteredFindings = computed(() => findings.value.filter((f) => {
  if (filterStatus.value && f.status !== filterStatus.value) return false
  if (filterReview.value && f.review_status !== filterReview.value) return false
  return true
}))

function statusLabel(s) {
  return { queued: '排队中', running: '执行中', cancel_requested: '取消请求已提交',
    cancelled: '已取消', completed: '已完成', failed: '失败', interrupted: '中断' }[s] || s
}
function statusType(s) {
  return { queued: 'info', running: 'primary', cancel_requested: 'warning',
    cancelled: 'warning', completed: 'success', failed: 'danger', interrupted: 'danger' }[s] || 'info'
}
function moduleType(s) {
  return { pending: 'info', running: 'primary', completed: 'success', partial: 'warning',
    failed: 'danger', unsupported: 'info', cancelled: 'warning' }[s] || 'info'
}
function sevType(s) {
  return { critical: 'danger', high: 'danger', medium: 'warning', low: 'success', info: 'info' }[s] || 'info'
}
function fmt(v) { return v ? new Date(v + 'Z').toLocaleString() : '-' }

async function load() {
  try {
    task.value = await api.getTask(props.id)
    findings.value = await api.listFindings(props.id)
    otherTasks.value = (await api.listTasks()).filter((t) => t.id !== props.id)
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

async function cancel() {
  try {
    await api.cancelTask(props.id)
    ElMessage.success('已提交取消请求')
    await load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

function openReport() { window.open(api.reportUrl(props.id), '_blank') }
function onSelect(rows) { selected.value = rows }

async function batch(status) {
  try {
    const res = await api.batchReview(selected.value.map((f) => f.id), status)
    ElMessage.success(`已更新 ${res.updated} 条`)
    await load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

async function runCompare() {
  try {
    compare.value = await api.compareTasks(props.id, compareTaskId.value)
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

watch(() => props.id, load)
onMounted(() => {
  load()
  timer = setInterval(load, 2500)
})
onBeforeUnmount(() => timer && clearInterval(timer))
</script>

<style scoped>
.head-card { margin-bottom: 16px; }
.head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; }
.title { font-size: 17px; font-weight: 600; display: flex; align-items: center; gap: 8px; }
.sub { color: #909399; font-size: 12px; margin-top: 4px; }
.mono { font-family: Consolas, monospace; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; }
.stats { margin-top: 16px; }
.stat { background: #f7f8fa; border: 1px solid #eaecf0; border-radius: 6px; padding: 8px 12px; }
.stat .k { font-size: 11px; color: #909399; }
.stat .v { font-size: 20px; font-weight: 600; }
.stat .v.small { font-size: 13px; font-weight: 400; }
.alert { margin-top: 12px; }
.section { margin-bottom: 16px; }
.card-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
.filters { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.note-text { color: #606266; font-size: 12px; }
.st-confirmed { color: #b42318; font-weight: 600; }
.st-lead { color: #b54708; font-weight: 600; }
.muted { color: #909399; font-size: 12px; }
.cmp-box { border: 1px solid #eaecf0; border-radius: 6px; padding: 10px 12px; min-height: 70px; }
.cmp-box .k { font-weight: 600; font-size: 13px; margin-bottom: 6px; }
.cmp-box.new { background: #fff5f5; }
.cmp-box.fixed { background: #f2fbf5; }
.cmp-box.still { background: #fffaf0; }
.cmp-item { font-size: 12px; color: #4a5568; margin: 2px 0; }
</style>