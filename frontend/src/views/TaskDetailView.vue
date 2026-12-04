<template>
  <div v-loading="loading && !task">
    <template v-if="task">
      <PageHeader :back="'/tasks'" back-text="返回任务列表">
        <template #title>
          <span>{{ task.target_name || '扫描任务' }}</span>
          <StatusBadge :status="task.status" />
          <el-tag v-if="task.phase" size="small" type="info" effect="plain">{{ task.phase }}</el-tag>
        </template>
        <template #desc>
          <span class="meta-line">
            <span>任务 ID：<span class="mono">{{ task.id }}</span></span>
            <el-button link size="small" :icon="CopyDocument" @click="copyId">复制</el-button>
            <span>·</span>
            <span>模块：{{ task.modules.map(moduleLabel).join('、') }}</span>
            <span>·</span>
            <span>创建于 {{ fmtTime(task.created_at) }}</span>
          </span>
        </template>
        <template #actions>
          <el-button :icon="Refresh" @click="load()">刷新</el-button>
          <el-button :icon="Aim" @click="$router.push({ path: '/scan/new', query: { target: task.target_id } })">
            再次扫描
          </el-button>
          <el-button v-if="canCancel" type="warning" plain :icon="VideoPause" @click="cancel">取消任务</el-button>
          <el-button type="primary" :icon="Document" @click="openReport">HTML 报告</el-button>
        </template>
      </PageHeader>

      <!-- 概览指标与状态告警 -->
      <div class="panel">
        <div class="panel-body">
          <div class="progress-bar-wrap">
            <div class="progress-head">
              <span class="small muted">整体输入点进度（{{ task.input_point_done }} / {{ task.input_point_total }}）</span>
              <span class="mono small">{{ percent(task) }}%</span>
            </div>
            <el-progress :percentage="percent(task)" :show-text="false" :stroke-width="8" :status="progressStatus" />
          </div>

          <div class="kpi-grid">
            <div class="kpi">
              <div class="k">发现漏洞 / 线索</div>
              <div class="v" :class="{ hot: confirmedCount > 0 }">{{ findings.length || task.finding_count }}</div>
              <div class="s">已确认 <b>{{ confirmedCount }}</b> · 线索 {{ leadCount }}</div>
            </div>
            <div class="kpi">
              <div class="k">高危及以上</div>
              <div class="v" :class="{ hot: highSevCount > 0 }">{{ highSevCount }}</div>
              <div class="s">中危 {{ medSevCount }} · 低危/信息 {{ lowSevCount }}</div>
            </div>
            <div class="kpi">
              <div class="k">累计请求</div>
              <div class="v">{{ task.request_count.toLocaleString() }}</div>
              <div class="s">待复核 {{ openReviewCount }} 条</div>
            </div>
            <div class="kpi">
              <div class="k">执行耗时</div>
              <div class="v small-v">{{ task.started_at ? duration(task.started_at, task.finished_at) : '等待执行' }}</div>
              <div class="s">{{ task.finished_at ? `结束于 ${fmtTime(task.finished_at).slice(11)}` : (task.started_at ? `开始于 ${fmtTime(task.started_at).slice(11)}` : 'Worker 队列中') }}</div>
            </div>
            <div class="kpi">
              <div class="k">会话与稳定性</div>
              <div class="v small-v" :class="{ hot: ['failed', 'expired'].includes(task.auth_status) }">
                {{ authLabel }}
              </div>
              <div class="s">重试 {{ task.retry_count }} · 退避 {{ task.throttled_count }} · 刷新 {{ task.session_refreshes }}</div>
            </div>
          </div>

          <el-alert v-if="task.error" :title="`执行异常：${task.error}`" type="error" :closable="false" show-icon class="alert" />
          <el-alert v-if="['failed', 'expired'].includes(task.auth_status)"
                    :title="`认证状态异常（${authLabel}）：${task.auth_detail || '请检查账号凭据或会话有效期'}`"
                    type="error" :closable="false" show-icon class="alert" />
          <div v-if="noteLines.length" class="notes-box">
            <div class="notes-head" @click="notesExpanded = !notesExpanded">
              <el-icon><InfoFilled /></el-icon>
              <span>覆盖范围与安全拦截说明（{{ noteLines.length }} 条）</span>
              <span class="muted small">—— 未探测不等于无漏洞</span>
              <div class="grow" />
              <el-button link size="small" type="primary">{{ notesExpanded ? '收起' : '展开全部' }}</el-button>
            </div>
            <ul class="notes-list">
              <li v-for="(line, i) in (notesExpanded ? noteLines : noteLines.slice(0, 3))" :key="i">{{ line }}</li>
            </ul>
          </div>
        </div>
      </div>

      <!-- 模块执行情况 -->
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title"><el-icon><Cpu /></el-icon>模块执行情况</div>
          <span class="muted small">共 {{ task.module_runs?.length || 0 }} 个模块</span>
        </div>
        <div class="panel-body flush">
          <el-table :data="task.module_runs" size="small" empty-text="尚无模块执行记录">
            <el-table-column label="模块" width="160">
              <template #default="{ row }">
                <div class="mod-cell">
                  <b>{{ moduleLabel(row.module) }}</b>
                  <span class="mono muted small">{{ row.module }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="120">
              <template #default="{ row }">
                <el-tag :type="moduleStatus(row.status).type" size="small" effect="light">
                  {{ moduleStatus(row.status).label }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="输入点完成" width="170">
              <template #default="{ row }">
                <div class="flex gap-8">
                  <el-progress :percentage="row.points_total ? Math.round((row.points_done / row.points_total) * 100) : 0"
                               :show-text="false" :stroke-width="5" class="grow" />
                  <span class="mono small">{{ row.points_done }}/{{ row.points_total }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="points_unsupported" label="不适用点" width="90" align="center" />
            <el-table-column prop="requests_made" label="发送请求" width="95" align="right" />
            <el-table-column label="发现" width="80" align="center">
              <template #default="{ row }">
                <b :class="{ 'c-danger': row.findings_count > 0 }">{{ row.findings_count }}</b>
              </template>
            </el-table-column>
            <el-table-column label="备注 / 未覆盖原因" min-width="240">
              <template #default="{ row }">
                <span class="muted small">{{ row.error || row.unsupported_reason || '-' }}</span>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>

      <!-- 发现清单 -->
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">
            <el-icon><Aim /></el-icon>发现清单
            <span class="muted small">（筛选出 {{ filteredFindings.length }} / {{ findings.length }} 条）</span>
          </div>
          <div class="filters">
            <div class="seg">
              <button v-for="s in statusTabs" :key="s.val" class="seg-btn" :class="{ on: filterStatus === s.val }"
                      @click="filterStatus = s.val">
                {{ s.label }}<span class="cnt">{{ s.count }}</span>
              </button>
            </div>
            <el-select v-model="filterSeverity" size="small" placeholder="风险等级" clearable class="w-110">
              <el-option v-for="k in SEVERITY_ORDER" :key="k" :label="SEVERITY[k].label" :value="k" />
            </el-select>
            <el-select v-model="filterCategory" size="small" placeholder="漏洞类别" clearable class="w-130">
              <el-option v-for="c in categoriesPresent" :key="c" :label="moduleLabel(c)" :value="c" />
            </el-select>
            <el-select v-model="filterReview" size="small" placeholder="复核状态" clearable class="w-110">
              <el-option label="待复核" value="open" />
              <el-option label="已接受" value="accepted" />
              <el-option label="误报" value="rejected" />
            </el-select>
            <el-input v-model="keyword" size="small" :prefix-icon="Search" placeholder="搜索 URL / 参数 / 标题" clearable class="w-200" />
          </div>
        </div>

        <div v-if="selected.length" class="batch-bar">
          <span>已勾选 <b>{{ selected.length }}</b> 条发现</span>
          <el-button size="small" type="success" plain @click="batch('accepted')">批量确认接受</el-button>
          <el-button size="small" type="danger" plain @click="batch('rejected')">批量排除误报</el-button>
          <el-button size="small" @click="batch('open')">重置为待复核</el-button>
        </div>

        <div class="panel-body flush">
          <el-table :data="filteredFindings" row-key="id" row-class-name="clickable"
                    empty-text="暂无符合条件的发现" @selection-change="(rows) => (selected = rows)"
                    @row-click="(row) => $router.push(`/findings/${row.id}`)">
            <el-table-column type="selection" width="44" />
            <el-table-column label="风险" width="84">
              <template #default="{ row }"><SeverityTag :level="row.severity" /></template>
            </el-table-column>
            <el-table-column label="漏洞标题 / 规则" min-width="250">
              <template #default="{ row }">
                <div class="f-title">{{ row.title }}</div>
                <div class="mono muted small">{{ row.rule_id }}</div>
              </template>
            </el-table-column>
            <el-table-column label="类别" width="95">
              <template #default="{ row }">
                <span class="mod-chip">{{ moduleShort(row.category) }}</span>
              </template>
            </el-table-column>
            <el-table-column label="接口与参数" min-width="260">
              <template #default="{ row }">
                <div class="endpoint ellipsis" :title="row.url">
                  <span class="method" :class="row.method">{{ row.method }}</span>
                  <span class="mono">{{ shortUrl(row.url) }}</span>
                </div>
                <div class="mono muted small">{{ row.parameter_location }}: <b>{{ row.parameter_name || '-' }}</b></div>
              </template>
            </el-table-column>
            <el-table-column label="结论 / 置信度" width="135">
              <template #default="{ row }">
                <el-tag size="small" :type="findingStatus(row.status).type" effect="plain">
                  {{ findingStatus(row.status).label }}
                </el-tag>
                <span class="muted small ml-6">{{ confidenceLabel(row.confidence) }}</span>
              </template>
            </el-table-column>
            <el-table-column label="人工复核" width="125" align="center">
              <template #default="{ row }">
                <div @click.stop>
                  <el-dropdown trigger="click" @command="(cmd) => quickReview(row, cmd)">
                    <span class="review-pill" :class="`rv-${row.review_status}`">
                      {{ reviewStatus(row.review_status).label }}
                      <el-icon class="el-icon--right"><ArrowDown /></el-icon>
                    </span>
                    <template #dropdown>
                      <el-dropdown-menu>
                        <el-dropdown-item command="accepted">确认接受</el-dropdown-item>
                        <el-dropdown-item command="rejected">误报排除</el-dropdown-item>
                        <el-dropdown-item command="open">待复核</el-dropdown-item>
                      </el-dropdown-menu>
                    </template>
                  </el-dropdown>
                </div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>

      <!-- 复扫对比 -->
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title"><el-icon><Switch /></el-icon>复扫差异对比</div>
          <div class="filters">
            <span class="muted small">基准（旧任务）：</span>
            <el-select v-model="compareTaskId" size="small" placeholder="选择历史任务进行指纹对比" filterable class="w-280">
              <el-option v-for="t in sortedOtherTasks" :key="t.id" :value="t.id"
                         :label="`${t.id.slice(0, 8)} · ${t.target_name} · ${t.finding_count} 发现`">
                <div class="cmp-opt">
                  <span>
                    <el-tag v-if="t.target_id === task.target_id" size="small" type="success" effect="plain" class="mr-6">同目标</el-tag>
                    <span class="mono">{{ t.id.slice(0, 8) }}</span> · {{ t.target_name }}
                  </span>
                  <span class="muted small">{{ t.finding_count }} 发现</span>
                </div>
              </el-option>
            </el-select>
            <el-button size="small" type="primary" :disabled="!compareTaskId" :loading="comparing" @click="runCompare">
              开始对比
            </el-button>
          </div>
        </div>
        <div class="panel-body">
          <div v-if="!compare" class="muted small">
            选择一个历史任务作为基准，按漏洞指纹（<code>fingerprint</code>）对比当前任务相对基准任务的「新增漏洞 / 已修复 / 仍存在」。
          </div>
          <el-row v-else :gutter="14">
            <el-col v-for="col in compareCols" :key="col.key" :xs="24" :md="8">
              <div class="cmp-box" :class="col.cls">
                <div class="cmp-head">
                  <span>{{ col.title }}</span>
                  <span class="cmp-count">{{ col.items.length }}</span>
                </div>
                <div v-if="!col.items.length" class="muted small empty-cmp">无记录</div>
                <div v-for="f in col.items" :key="f.id" class="cmp-item" @click="$router.push(`/findings/${f.id}`)">
                  <SeverityTag :level="f.severity" />
                  <div class="grow">
                    <div class="ellipsis">{{ f.title }}</div>
                    <div class="mono muted small ellipsis">{{ f.parameter_location }}:{{ f.parameter_name }} · {{ shortUrl(f.url) }}</div>
                  </div>
                </div>
              </div>
            </el-col>
          </el-row>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import {
  Refresh, Aim, VideoPause, Document, CopyDocument, InfoFilled, Cpu, Search, ArrowDown, Switch,
} from '@element-plus/icons-vue'
import api from '../api'
import PageHeader from '../components/PageHeader.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SeverityTag from '../components/SeverityTag.vue'
import {
  ACTIVE_STATUSES, SEVERITY, SEVERITY_ORDER, confidenceLabel, copyText, duration, errMsg,
  findingStatus, fmtTime, moduleLabel, moduleShort, moduleStatus, percent, reviewStatus,
} from '../utils/format'

const props = defineProps({ id: String })

const loading = ref(false)
const task = ref(null)
const findings = ref([])
const otherTasks = ref([])
const filterStatus = ref('')
const filterSeverity = ref('')
const filterCategory = ref('')
const filterReview = ref('')
const keyword = ref('')
const selected = ref([])
const notesExpanded = ref(false)
const compareTaskId = ref('')
const compare = ref(null)
const comparing = ref(false)
let timer = null

const canCancel = computed(() => ['queued', 'running'].includes(task.value?.status))
const progressStatus = computed(() => {
  const s = task.value?.status
  if (s === 'completed') return 'success'
  if (['failed', 'interrupted'].includes(s)) return 'exception'
  if (['cancelled', 'cancel_requested'].includes(s)) return 'warning'
  return undefined
})

const authLabel = computed(() => ({
  none: '未启用认证',
  ok: '登录正常',
  failed: '登录失败',
  expired: '会话已失效',
}[task.value?.auth_status] || task.value?.auth_status || '未启用'))

const noteLines = computed(() =>
  (task.value?.notes || '').split(/\r?\n|；/).map((s) => s.trim()).filter(Boolean))

const confirmedCount = computed(() => findings.value.filter((f) => f.status === 'confirmed').length)
const leadCount = computed(() => findings.value.filter((f) => f.status !== 'confirmed').length)
const highSevCount = computed(() => findings.value.filter((f) => ['critical', 'high'].includes(f.severity)).length)
const medSevCount = computed(() => findings.value.filter((f) => f.severity === 'medium').length)
const lowSevCount = computed(() => findings.value.filter((f) => ['low', 'info'].includes(f.severity)).length)
const openReviewCount = computed(() => findings.value.filter((f) => f.review_status === 'open').length)

const statusTabs = computed(() => [
  { val: '', label: '全部', count: findings.value.length },
  { val: 'confirmed', label: '已确认', count: confirmedCount.value },
  { val: 'lead', label: '疑似线索', count: leadCount.value },
])

const categoriesPresent = computed(() => [...new Set(findings.value.map((f) => f.category).filter(Boolean))])

const filteredFindings = computed(() => {
  const k = keyword.value.trim().toLowerCase()
  return findings.value
    .filter((f) => !filterStatus.value || f.status === filterStatus.value)
    .filter((f) => !filterSeverity.value || f.severity === filterSeverity.value)
    .filter((f) => !filterCategory.value || f.category === filterCategory.value)
    .filter((f) => !filterReview.value || f.review_status === filterReview.value)
    .filter((f) => !k || `${f.title} ${f.url} ${f.parameter_name} ${f.rule_id}`.toLowerCase().includes(k))
    .sort((a, b) => (SEVERITY[b.severity]?.rank || 0) - (SEVERITY[a.severity]?.rank || 0))
})

const sortedOtherTasks = computed(() => {
  const tid = task.value?.target_id
  return [...otherTasks.value].sort((a, b) => {
    const sameA = a.target_id === tid ? 1 : 0
    const sameB = b.target_id === tid ? 1 : 0
    if (sameA !== sameB) return sameB - sameA
    return String(b.created_at).localeCompare(String(a.created_at))
  })
})

const compareCols = computed(() => compare.value ? [
  { key: 'new', title: '当前任务新增', cls: 'new', items: compare.value.new || [] },
  { key: 'fixed', title: '相比基准已修复', cls: 'fixed', items: compare.value.fixed || [] },
  { key: 'still', title: '仍然存在', cls: 'still', items: compare.value.still_present || [] },
] : [])

function shortUrl(u) {
  try {
    const parsed = new URL(u)
    return parsed.pathname + parsed.search
  } catch (e) {
    return u
  }
}

async function copyId() {
  if (await copyText(task.value.id)) ElMessage.success('已复制任务 ID')
}

function openReport() { window.open(api.reportUrl(props.id), '_blank') }

async function load(silent = false) {
  if (!silent) loading.value = true
  try {
    const [tk, fd] = await Promise.all([api.getTask(props.id), api.listFindings(props.id)])
    task.value = tk
    findings.value = fd
    if (!otherTasks.value.length) {
      const all = await api.listTasks().catch(() => [])
      otherTasks.value = all.filter((t) => t.id !== props.id)
      const sameTarget = otherTasks.value.find((t) => t.target_id === tk.target_id && t.status === 'completed')
      if (sameTarget && !compareTaskId.value) compareTaskId.value = sameTarget.id
    }
  } catch (e) {
    if (!silent) ElMessage.error(errMsg(e))
  } finally {
    loading.value = false
  }
}

async function cancel() {
  try {
    await api.cancelTask(props.id)
    ElMessage.success('已提交取消请求')
    await load()
  } catch (e) {
    ElMessage.error(errMsg(e))
  }
}

async function quickReview(row, status) {
  try {
    await api.reviewFinding(row.id, status)
    row.review_status = status
    ElMessage.success('复核状态已更新')
  } catch (e) {
    ElMessage.error(errMsg(e))
  }
}

async function batch(status) {
  try {
    const res = await api.batchReview(selected.value.map((f) => f.id), status)
    ElMessage.success(`已批量更新 ${res.updated} 条发现`)
    await load(true)
  } catch (e) {
    ElMessage.error(errMsg(e))
  }
}

async function runCompare() {
  if (!compareTaskId.value) return
  comparing.value = true
  try {
    // compareTasks(base, other): 后端计算 other 相对 base 的 new / fixed / still_present
    compare.value = await api.compareTasks(compareTaskId.value, props.id)
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    comparing.value = false
  }
}

watch(() => props.id, () => {
  otherTasks.value = []
  compare.value = null
  compareTaskId.value = ''
  load()
})

onMounted(() => {
  load()
  timer = setInterval(() => {
    if (document.hidden) return
    if (ACTIVE_STATUSES.includes(task.value?.status)) load(true)
  }, 2500)
})
onBeforeUnmount(() => timer && clearInterval(timer))
</script>

<style scoped>
.meta-line { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.progress-bar-wrap { margin-bottom: 16px; }
.progress-head { display: flex; justify-content: space-between; margin-bottom: 6px; }

.kpi-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; }
@media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.kpi {
  background: var(--vs-surface-2); border: 1px solid var(--vs-border);
  border-radius: 8px; padding: 12px 14px;
}
.kpi .k { font-size: 12px; color: var(--vs-muted); }
.kpi .v { font-size: 22px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
.kpi .v.small-v { font-size: 16px; line-height: 27px; }
.kpi .v.hot { color: var(--vs-danger); }
.kpi .s { font-size: 12px; color: var(--vs-text-2); margin-top: 4px; }

.alert { margin-top: 12px; }
.notes-box {
  margin-top: 12px; padding: 10px 14px; border-radius: 8px;
  background: var(--vs-surface-2); border: 1px solid var(--vs-border);
}
.notes-head { display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; }
.notes-head .el-icon { color: var(--vs-accent); }
.notes-list { margin: 8px 0 0; padding-left: 20px; font-size: 12.5px; color: var(--vs-text-2); line-height: 1.65; }

.mod-cell { display: flex; flex-direction: column; }
.c-danger { color: var(--vs-danger); }

.filters { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.seg { display: inline-flex; background: var(--vs-surface-3); padding: 2px; border-radius: 7px; gap: 2px; }
.seg-btn {
  border: none; background: transparent; padding: 4px 10px; border-radius: 5px; cursor: pointer;
  font-size: 12.5px; color: var(--vs-text-2); display: inline-flex; align-items: center; gap: 5px; font-family: inherit;
}
.seg-btn.on { background: var(--vs-surface); color: var(--vs-text); font-weight: 600; box-shadow: var(--vs-shadow); }
.cnt { font-size: 11px; padding: 0 5px; border-radius: 8px; background: var(--vs-border); color: var(--vs-text-2); }
.seg-btn.on .cnt { background: var(--vs-accent-soft); color: var(--vs-accent); }
.w-110 { width: 110px; }
.w-130 { width: 130px; }
.w-200 { width: 200px; }
.w-280 { width: 280px; }

.batch-bar {
  display: flex; align-items: center; gap: 10px; padding: 8px 18px;
  background: var(--vs-accent-soft); border-bottom: 1px solid var(--vs-border); font-size: 13px;
}

.f-title { font-weight: 600; color: var(--vs-text); }
.mod-chip {
  display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 11.5px;
  font-family: var(--vs-font-mono); background: var(--vs-accent-soft); color: var(--vs-accent);
}
.endpoint { display: flex; align-items: center; gap: 6px; }
.method { font-family: var(--vs-font-mono); font-weight: 700; font-size: 11.5px; color: var(--vs-ok); }
.method.POST { color: var(--el-color-warning); }
.method.PUT, .method.PATCH { color: var(--vs-sev-low); }
.method.DELETE { color: var(--vs-danger); }
.ml-6 { margin-left: 6px; }
.mr-6 { margin-right: 6px; }

.review-pill {
  display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px;
  font-size: 12px; cursor: pointer; user-select: none;
  background: var(--vs-surface-3); color: var(--vs-text-2);
}
.review-pill.rv-accepted { background: var(--el-color-success-light-9); color: var(--vs-ok); font-weight: 600; }
.review-pill.rv-rejected { background: var(--el-color-danger-light-9); color: var(--vs-danger); }

.cmp-opt { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.cmp-box {
  border: 1px solid var(--vs-border); border-radius: 10px; padding: 12px 14px;
  min-height: 110px; margin-bottom: 8px;
}
.cmp-box.new { border-top: 3px solid var(--vs-danger); }
.cmp-box.fixed { border-top: 3px solid var(--vs-ok); }
.cmp-box.still { border-top: 3px solid var(--el-color-warning); }
.cmp-head { display: flex; justify-content: space-between; align-items: center; font-weight: 600; margin-bottom: 10px; }
.cmp-count {
  font-size: 13px; padding: 1px 8px; border-radius: 999px;
  background: var(--vs-surface-3); font-variant-numeric: tabular-nums;
}
.empty-cmp { padding: 12px 0; text-align: center; }
.cmp-item {
  display: flex; align-items: center; gap: 10px; padding: 8px; border-radius: 6px; cursor: pointer;
  transition: background 0.12s;
}
.cmp-item:hover { background: var(--vs-surface-2); }
</style>
