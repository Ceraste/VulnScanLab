<template>
  <div>
    <PageHeader title="安全态势概览" desc="汇总目标、任务与最近扫描发现；所有统计来自本机扫描数据库。">
      <template #actions>
        <el-button :icon="Refresh" :loading="loading" @click="load(true)">刷新</el-button>
        <el-button type="primary" :icon="Aim" @click="$router.push('/scan/new')">发起扫描</el-button>
      </template>
    </PageHeader>

    <!-- 统计卡片 -->
    <el-row :gutter="16" class="stats">
      <el-col :xs="12" :md="6">
        <StatCard label="扫描目标" :value="targets.length" unit="个" :icon="Monitor" to="/targets"
                  :sub="`允许主机 ${hostCount} 个`" />
      </el-col>
      <el-col :xs="12" :md="6">
        <StatCard label="扫描任务" :value="tasks.length" unit="个" :icon="List" color="#7048e8" to="/tasks"
                  :sub="activeCount ? `${activeCount} 个正在执行 / 排队` : '当前无运行任务'" />
      </el-col>
      <el-col :xs="12" :md="6">
        <StatCard label="累计发现" :value="totalFindings" unit="条" :icon="Search" color="#f08c00"
                  :sub="`累计发送请求 ${totalRequests.toLocaleString()} 次`" />
      </el-col>
      <el-col :xs="12" :md="6">
        <StatCard label="已确认漏洞" :value="confirmedCount" unit="条" :icon="WarningFilled" color="#e03131"
                  :sub="`高危及以上 ${highCount} 条 · 待复核 ${openCount} 条`" />
      </el-col>
    </el-row>

    <!-- 首次使用引导 -->
    <div v-if="!loading && !targets.length" class="panel onboard">
      <div class="panel-body">
        <div class="onboard-title">三步完成第一次扫描</div>
        <div class="steps">
          <div class="step" @click="$router.push('/targets?create=1')">
            <div class="num">1</div>
            <div><b>添加目标</b><div class="muted small">填写基础 URL 与允许范围（主机 / 路径前缀）</div></div>
          </div>
          <el-icon class="arrow"><ArrowRight /></el-icon>
          <div class="step" @click="$router.push('/scan/new')">
            <div class="num">2</div>
            <div><b>配置扫描</b><div class="muted small">选择检测模块、登录账号与限速策略</div></div>
          </div>
          <el-icon class="arrow"><ArrowRight /></el-icon>
          <div class="step" @click="$router.push('/tasks')">
            <div class="num">3</div>
            <div><b>复核结果</b><div class="muted small">查看证据、标记误报并导出 HTML 报告</div></div>
          </div>
        </div>
      </div>
    </div>

    <el-row :gutter="16">
      <!-- 左：分布 -->
      <el-col :xs="24" :lg="10">
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title"><el-icon><PieChart /></el-icon>风险等级分布</div>
            <span class="muted small">最近 {{ sampledTasks }} 个有发现的任务</span>
          </div>
          <div class="panel-body">
            <div v-if="!aggFindings.length" class="empty-mini">暂无发现数据</div>
            <template v-else>
              <div class="sev-strip">
                <div v-for="s in sevStats" v-show="s.count" :key="s.key" class="seg"
                     :style="{ flex: s.count, background: s.color }" :title="`${s.label} ${s.count}`" />
              </div>
              <div class="bar-list">
                <div v-for="s in sevStats" :key="s.key" class="bar-row">
                  <span class="dot" :style="{ background: s.color }" />
                  <span class="bar-label">{{ s.label }}</span>
                  <div class="bar"><div class="fill" :style="{ width: s.pct + '%', background: s.color }" /></div>
                  <span class="bar-val">{{ s.count }}</span>
                </div>
              </div>
            </template>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title"><el-icon><Histogram /></el-icon>漏洞类型分布</div>
            <span class="muted small">已确认 / 线索</span>
          </div>
          <div class="panel-body">
            <div v-if="!catStats.length" class="empty-mini">暂无发现数据</div>
            <div v-for="c in catStats" :key="c.key" class="cat-row">
              <div class="cat-head">
                <span class="cat-name">{{ c.label }}<span class="muted small"> · {{ c.key }}</span></span>
                <span class="small"><b class="c-confirmed">{{ c.confirmed }}</b> / <span class="c-lead">{{ c.lead }}</span></span>
              </div>
              <div class="stack">
                <div class="s-confirmed" :style="{ width: (c.confirmed / catMax) * 100 + '%' }" />
                <div class="s-lead" :style="{ width: (c.lead / catMax) * 100 + '%' }" />
              </div>
            </div>
          </div>
        </div>
      </el-col>

      <!-- 右：最近任务 -->
      <el-col :xs="24" :lg="14">
        <div class="panel recent">
          <div class="panel-head">
            <div class="panel-title"><el-icon><Clock /></el-icon>最近任务</div>
            <el-button link type="primary" @click="$router.push('/tasks')">查看全部</el-button>
          </div>
          <div class="panel-body flush">
            <el-empty v-if="!recentTasks.length" description="还没有扫描任务" :image-size="80">
              <el-button type="primary" @click="$router.push('/scan/new')">发起第一次扫描</el-button>
            </el-empty>
            <div v-for="t in recentTasks" :key="t.id" class="task-row" @click="$router.push(`/tasks/${t.id}`)">
              <div class="task-main">
                <div class="task-title">
                  <span class="ellipsis">{{ t.target_name || '未命名目标' }}</span>
                  <StatusBadge :status="t.status" />
                </div>
                <div class="task-meta">
                  <span class="mono">{{ t.id.slice(0, 8) }}</span>
                  <span>·</span>
                  <span>{{ t.modules.map(moduleShort).join(' / ') }}</span>
                  <span>·</span>
                  <span>{{ fromNow(t.created_at) }}</span>
                </div>
                <el-progress v-if="isActive(t)" :percentage="percent(t)" :stroke-width="4" :show-text="false" class="prog" />
              </div>
              <div class="task-side">
                <div class="fnum" :class="{ hot: t.finding_count }">{{ t.finding_count }}</div>
                <div class="muted small">发现</div>
              </div>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title"><el-icon><Warning /></el-icon>最新高风险发现</div>
          </div>
          <div class="panel-body flush">
            <div v-if="!topFindings.length" class="empty-mini pad">暂无已确认的中高危发现</div>
            <div v-for="f in topFindings" :key="f.id" class="finding-row" @click="$router.push(`/findings/${f.id}`)">
              <SeverityTag :level="f.severity" />
              <div class="grow">
                <div class="ellipsis f-title">{{ f.title }}</div>
                <div class="mono muted ellipsis small">{{ f.method }} {{ f.url }} · {{ f.parameter_name }}</div>
              </div>
              <el-tag size="small" :type="findingStatus(f.status).type" effect="plain">
                {{ findingStatus(f.status).label }}
              </el-tag>
            </div>
          </div>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import {
  Refresh, Aim, Monitor, List, Search, WarningFilled, Warning, PieChart, Histogram, Clock, ArrowRight,
} from '@element-plus/icons-vue'
import api from '../api'
import PageHeader from '../components/PageHeader.vue'
import StatCard from '../components/StatCard.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SeverityTag from '../components/SeverityTag.vue'
import {
  ACTIVE_STATUSES, SEVERITY, SEVERITY_ORDER, errMsg, findingStatus, fromNow, moduleLabel, moduleShort, percent,
} from '../utils/format'

const SAMPLE_TASKS = 10

const loading = ref(false)
const targets = ref([])
const tasks = ref([])
const aggFindings = ref([])
const sampledTasks = ref(0)
let timer = null
let lastAggKey = ''

const isActive = (t) => ACTIVE_STATUSES.includes(t.status)
const activeCount = computed(() => tasks.value.filter(isActive).length)
const hostCount = computed(() => targets.value.reduce((n, t) => n + (t.allowed_hosts?.length || 0), 0))
const totalFindings = computed(() => tasks.value.reduce((n, t) => n + (t.finding_count || 0), 0))
const totalRequests = computed(() => tasks.value.reduce((n, t) => n + (t.request_count || 0), 0))
const confirmedCount = computed(() => aggFindings.value.filter((f) => f.status === 'confirmed').length)
const highCount = computed(() => aggFindings.value.filter((f) => ['critical', 'high'].includes(f.severity)).length)
const openCount = computed(() => aggFindings.value.filter((f) => f.review_status === 'open').length)

const recentTasks = computed(() =>
  [...tasks.value].sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 6))

const sevStats = computed(() => {
  const total = aggFindings.value.length || 1
  return SEVERITY_ORDER.map((key) => {
    const count = aggFindings.value.filter((f) => f.severity === key).length
    return { key, label: SEVERITY[key].label, color: SEVERITY[key].color, count, pct: (count / total) * 100 }
  })
})

const catStats = computed(() => {
  const map = new Map()
  for (const f of aggFindings.value) {
    const key = f.category || 'other'
    if (!map.has(key)) map.set(key, { key, label: moduleLabel(key), confirmed: 0, lead: 0 })
    map.get(key)[f.status === 'confirmed' ? 'confirmed' : 'lead'] += 1
  }
  return [...map.values()].sort((a, b) => b.confirmed + b.lead - (a.confirmed + a.lead))
})
const catMax = computed(() => Math.max(1, ...catStats.value.map((c) => c.confirmed + c.lead)))

const topFindings = computed(() =>
  aggFindings.value
    .filter((f) => f.status === 'confirmed' && SEVERITY[f.severity]?.rank >= 3 && f.review_status !== 'rejected')
    .sort((a, b) => (SEVERITY[b.severity]?.rank || 0) - (SEVERITY[a.severity]?.rank || 0)
      || String(b.created_at).localeCompare(String(a.created_at)))
    .slice(0, 6))

async function loadFindings(force) {
  const withFindings = recentTasks.value.length
    ? [...tasks.value]
      .filter((t) => t.finding_count > 0)
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .slice(0, SAMPLE_TASKS)
    : []
  const key = withFindings.map((t) => `${t.id}:${t.finding_count}`).join('|')
  if (!force && key === lastAggKey) return
  lastAggKey = key
  const lists = await Promise.all(withFindings.map((t) => api.listFindings(t.id).catch(() => [])))
  aggFindings.value = lists.flat()
  sampledTasks.value = withFindings.length
}

async function load(force = false) {
  loading.value = true
  try {
    const [tg, tk] = await Promise.all([api.listTargets(), api.listTasks()])
    targets.value = tg
    tasks.value = tk
    await loadFindings(force)
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  load(true)
  timer = setInterval(() => { if (activeCount.value) load() }, 5000)
})
onBeforeUnmount(() => timer && clearInterval(timer))
</script>

<style scoped>
.stats { margin-bottom: 16px; row-gap: 16px; }
.el-col > .panel { margin-bottom: 16px; }
.el-col > .panel + .panel { margin-top: 0; }

.onboard { margin-bottom: 16px; background: linear-gradient(135deg, var(--vs-accent-soft), var(--vs-surface)); }
.onboard-title { font-weight: 600; font-size: 15px; margin-bottom: 14px; }
.steps { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.step {
  flex: 1; min-width: 200px; display: flex; gap: 12px; align-items: center; cursor: pointer;
  padding: 12px 14px; border-radius: 10px; background: var(--vs-surface); border: 1px solid var(--vs-border);
  transition: border-color 0.15s;
}
.step:hover { border-color: var(--vs-accent); }
.num {
  width: 30px; height: 30px; border-radius: 50%; flex: 0 0 auto; font-weight: 700;
  display: flex; align-items: center; justify-content: center; color: #fff; background: var(--vs-accent);
}
.arrow { color: var(--vs-muted); }

.empty-mini { color: var(--vs-muted); font-size: 13px; text-align: center; padding: 18px 0; }
.empty-mini.pad { padding: 28px 0; }

.sev-strip { display: flex; height: 10px; border-radius: 6px; overflow: hidden; gap: 2px; margin-bottom: 16px; }
.seg { min-width: 4px; }
.bar-list { display: flex; flex-direction: column; gap: 10px; }
.bar-row { display: flex; align-items: center; gap: 10px; font-size: 13px; }
.dot { width: 8px; height: 8px; border-radius: 2px; flex: 0 0 auto; }
.bar-label { width: 36px; color: var(--vs-text-2); }
.bar { flex: 1; height: 8px; border-radius: 4px; background: var(--vs-surface-3); overflow: hidden; }
.fill { height: 100%; border-radius: 4px; transition: width 0.4s; }
.bar-val { width: 32px; text-align: right; font-weight: 600; font-variant-numeric: tabular-nums; }

.cat-row + .cat-row { margin-top: 12px; }
.cat-head { display: flex; justify-content: space-between; margin-bottom: 5px; font-size: 13px; }
.cat-name { font-weight: 500; }
.c-confirmed { color: var(--vs-danger); }
.c-lead { color: var(--el-color-warning); }
.stack { display: flex; height: 8px; border-radius: 4px; background: var(--vs-surface-3); overflow: hidden; }
.s-confirmed { background: var(--vs-danger); }
.s-lead { background: var(--el-color-warning); opacity: 0.7; }

.task-row, .finding-row {
  display: flex; align-items: center; gap: 14px; padding: 12px 18px; cursor: pointer;
  border-bottom: 1px solid var(--vs-border); transition: background 0.12s;
}
.task-row:last-child, .finding-row:last-child { border-bottom: none; }
.task-row:hover, .finding-row:hover { background: var(--vs-surface-2); }
.task-main { flex: 1; min-width: 0; }
.task-title { display: flex; align-items: center; gap: 10px; font-weight: 600; }
.task-meta { display: flex; gap: 6px; font-size: 12px; color: var(--vs-muted); margin-top: 4px; flex-wrap: wrap; }
.prog { margin-top: 8px; }
.task-side { text-align: center; min-width: 48px; }
.fnum { font-size: 20px; font-weight: 700; color: var(--vs-muted); font-variant-numeric: tabular-nums; }
.fnum.hot { color: var(--vs-danger); }
.f-title { font-weight: 500; }
</style>
