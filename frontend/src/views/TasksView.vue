<template>
  <div>
    <PageHeader title="扫描任务" desc="任务由独立 Worker 进程串行执行；执行中的任务每 3 秒自动刷新。">
      <template #actions>
        <el-button :icon="Refresh" :loading="loading" @click="load()">刷新</el-button>
        <el-button type="primary" :icon="Plus" @click="$router.push('/scan/new')">新建扫描</el-button>
      </template>
    </PageHeader>

    <div class="panel">
      <div class="toolbar">
        <div class="seg">
          <button v-for="f in statusFilters" :key="f.key" class="seg-btn" :class="{ on: statusFilter === f.key }"
                  @click="statusFilter = f.key">
            {{ f.label }}<span class="cnt">{{ f.count }}</span>
          </button>
        </div>
        <div class="grow" />
        <el-select v-model="targetFilter" placeholder="全部目标" clearable filterable class="w-200">
          <el-option v-for="t in targets" :key="t.id" :label="t.name || t.base_url" :value="t.id" />
        </el-select>
        <el-input v-model="keyword" placeholder="搜索任务 ID / 目标" :prefix-icon="Search" clearable class="w-220" />
      </div>

      <el-table :data="paged" v-loading="loading && !tasks.length" row-key="id" row-class-name="clickable"
                @row-click="(row) => $router.push(`/tasks/${row.id}`)">
        <template #empty>
          <el-empty :description="tasks.length ? '没有符合筛选条件的任务' : '暂无扫描任务'" :image-size="80">
            <el-button v-if="!tasks.length" type="primary" @click="$router.push('/scan/new')">发起扫描</el-button>
          </el-empty>
        </template>
        <el-table-column label="任务" min-width="210">
          <template #default="{ row }">
            <div class="t-target">{{ row.target_name || '未命名目标' }}</div>
            <div class="mono muted small">{{ row.id.slice(0, 12) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="模块" min-width="170">
          <template #default="{ row }">
            <span v-for="m in row.modules" :key="m" class="mod">{{ moduleShort(m) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="170">
          <template #default="{ row }">
            <StatusBadge :status="row.status" />
            <div class="phase ellipsis" :title="row.phase">{{ row.phase }}</div>
          </template>
        </el-table-column>
        <el-table-column label="进度" width="170">
          <template #default="{ row }">
            <div class="prog-text small">
              <span>{{ row.input_point_done }}/{{ row.input_point_total }} 输入点</span>
              <span class="muted">{{ percent(row) }}%</span>
            </div>
            <el-progress :percentage="percent(row)" :show-text="false" :stroke-width="6"
                         :status="progressStatus(row)" />
          </template>
        </el-table-column>
        <el-table-column label="发现" width="80" align="center" sortable :sort-method="(a, b) => a.finding_count - b.finding_count">
          <template #default="{ row }">
            <span class="fnum" :class="{ hot: row.finding_count }">{{ row.finding_count }}</span>
          </template>
        </el-table-column>
        <el-table-column label="请求" width="90" align="right">
          <template #default="{ row }"><span class="num">{{ row.request_count.toLocaleString() }}</span></template>
        </el-table-column>
        <el-table-column label="创建 / 耗时" width="160">
          <template #default="{ row }">
            <div class="small" :title="fmtTime(row.created_at)">{{ fromNow(row.created_at) }}</div>
            <div class="muted small">{{ row.started_at ? duration(row.started_at, row.finished_at) : '未开始' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="150" fixed="right" align="center">
          <template #default="{ row }">
            <div class="ops" @click.stop>
              <el-tooltip content="HTML 报告"><el-button text :icon="Document" @click="openReport(row)" /></el-tooltip>
              <el-tooltip v-if="canCancel(row)" content="取消任务">
                <el-button text type="warning" :icon="VideoPause" @click="cancel(row)" />
              </el-tooltip>
              <el-tooltip content="删除"><el-button text type="danger" :icon="Delete" @click="remove(row)" /></el-tooltip>
            </div>
          </template>
        </el-table-column>
      </el-table>

      <div v-if="filtered.length > pageSize" class="pager">
        <el-pagination v-model:current-page="page" :page-size="pageSize" :total="filtered.length"
                       layout="total, prev, pager, next" background small />
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Plus, Search, Document, VideoPause, Delete } from '@element-plus/icons-vue'
import api from '../api'
import PageHeader from '../components/PageHeader.vue'
import StatusBadge from '../components/StatusBadge.vue'
import { ACTIVE_STATUSES, duration, errMsg, fmtTime, fromNow, moduleShort, percent } from '../utils/format'

const route = useRoute()
const tasks = ref([])
const targets = ref([])
const loading = ref(false)
const statusFilter = ref('all')
const targetFilter = ref(route.query.target || '')
const keyword = ref('')
const page = ref(1)
const pageSize = 15
let timer = null

const groups = {
  all: () => true,
  active: (t) => ACTIVE_STATUSES.includes(t.status),
  completed: (t) => t.status === 'completed',
  problem: (t) => ['failed', 'interrupted', 'cancelled'].includes(t.status),
}
const statusFilters = computed(() => [
  { key: 'all', label: '全部' },
  { key: 'active', label: '进行中' },
  { key: 'completed', label: '已完成' },
  { key: 'problem', label: '失败 / 取消' },
].map((f) => ({ ...f, count: tasks.value.filter(groups[f.key]).length })))

const filtered = computed(() => {
  const k = keyword.value.trim().toLowerCase()
  return [...tasks.value]
    .filter(groups[statusFilter.value])
    .filter((t) => !targetFilter.value || t.target_id === targetFilter.value)
    .filter((t) => !k || t.id.toLowerCase().includes(k) || (t.target_name || '').toLowerCase().includes(k))
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
})
const paged = computed(() => filtered.value.slice((page.value - 1) * pageSize, page.value * pageSize))
watch([statusFilter, targetFilter, keyword], () => { page.value = 1 })

const canCancel = (t) => ['queued', 'running'].includes(t.status)
function progressStatus(t) {
  if (t.status === 'completed') return 'success'
  if (['failed', 'interrupted'].includes(t.status)) return 'exception'
  if (['cancelled', 'cancel_requested'].includes(t.status)) return 'warning'
  return undefined
}

async function load(silent = false) {
  if (!silent) loading.value = true
  try {
    tasks.value = await api.listTasks()
  } catch (e) {
    if (!silent) ElMessage.error(errMsg(e))
  } finally {
    loading.value = false
  }
}

function openReport(row) { window.open(api.reportUrl(row.id), '_blank') }

async function cancel(row) {
  try {
    await api.cancelTask(row.id)
    ElMessage.success('已提交取消请求，Worker 会停止安排新探测并保留已有结果')
    await load()
  } catch (e) {
    ElMessage.error(errMsg(e))
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(`删除任务 ${row.id.slice(0, 10)}（${row.target_name}）及其 ${row.finding_count} 条发现？`,
      '删除任务', { type: 'warning', confirmButtonText: '删除', confirmButtonClass: 'el-button--danger' })
    await api.deleteTask(row.id)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(errMsg(e))
  }
}

onMounted(async () => {
  await load()
  api.listTargets().then((t) => { targets.value = t }).catch(() => {})
  let tick = 0
  timer = setInterval(() => {
    if (document.hidden) return
    tick += 1
    if (tasks.value.some((t) => ACTIVE_STATUSES.includes(t.status)) || tick % 5 === 0) load(true)
  }, 3000)
})
onBeforeUnmount(() => timer && clearInterval(timer))
</script>

<style scoped>
.toolbar { display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--vs-border); flex-wrap: wrap; }
.seg { display: inline-flex; background: var(--vs-surface-3); padding: 3px; border-radius: 8px; gap: 2px; }
.seg-btn {
  border: none; background: transparent; padding: 5px 12px; border-radius: 6px; cursor: pointer;
  font-size: 13px; color: var(--vs-text-2); display: inline-flex; align-items: center; gap: 6px; font-family: inherit;
}
.seg-btn:hover { color: var(--vs-text); }
.seg-btn.on { background: var(--vs-surface); color: var(--vs-text); font-weight: 600; box-shadow: var(--vs-shadow); }
.cnt { font-size: 11px; padding: 0 6px; border-radius: 8px; background: var(--vs-border); color: var(--vs-text-2); font-weight: 500; }
.seg-btn.on .cnt { background: var(--vs-accent-soft); color: var(--vs-accent); }
.w-200 { width: 200px; }
.w-220 { width: 220px; }

.t-target { font-weight: 600; }
.mod {
  display: inline-block; font-family: var(--vs-font-mono); font-size: 11.5px; padding: 0 6px; margin: 2px 4px 2px 0;
  border-radius: 4px; background: var(--vs-accent-soft); color: var(--vs-accent);
}
.phase { font-size: 11.5px; color: var(--vs-muted); margin-top: 4px; max-width: 150px; }
.prog-text { display: flex; justify-content: space-between; margin-bottom: 4px; }
.fnum { font-weight: 700; font-size: 15px; color: var(--vs-muted); font-variant-numeric: tabular-nums; }
.fnum.hot { color: var(--vs-danger); }
.num { font-variant-numeric: tabular-nums; }
.ops { display: inline-flex; }
.ops .el-button + .el-button { margin-left: 0; }
.pager { display: flex; justify-content: flex-end; padding: 12px 16px; border-top: 1px solid var(--vs-border); }
</style>
