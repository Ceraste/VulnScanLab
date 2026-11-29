<template>
  <div>
    <el-card shadow="never">
      <template #header>
        <div class="card-head">
          <span>扫描任务</span>
          <div>
            <el-tag size="small" type="info">Worker 单消费者：任务由 worker 进程串行执行</el-tag>
            <el-button link type="primary" @click="load">刷新</el-button>
          </div>
        </div>
      </template>
      <el-table :data="tasks" v-loading="loading" empty-text="暂无任务">
        <el-table-column label="任务 ID" width="150">
          <template #default="{ row }">
            <router-link :to="`/tasks/${row.id}`" class="mono">{{ row.id.slice(0, 10) }}</router-link>
          </template>
        </el-table-column>
        <el-table-column prop="target_name" label="目标" min-width="130" />
        <el-table-column label="模块" min-width="120">
          <template #default="{ row }">
            <el-tag v-for="m in row.modules" :key="m" size="small" class="chip">{{ m }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="150">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag>
            <div class="phase">{{ row.phase }}</div>
          </template>
        </el-table-column>
        <el-table-column label="进度" width="140">
          <template #default="{ row }">
            {{ row.input_point_done }}/{{ row.input_point_total }}
            <el-progress :percentage="percent(row)" :show-text="false" :stroke-width="5" />
          </template>
        </el-table-column>
        <el-table-column prop="finding_count" label="发现" width="70" />
        <el-table-column prop="request_count" label="请求" width="80" />
        <el-table-column label="创建时间" width="170">
          <template #default="{ row }">{{ fmt(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="200" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="$router.push(`/tasks/${row.id}`)">详情</el-button>
            <el-button v-if="row.status === 'running'" link type="warning" @click="cancel(row)">取消</el-button>
            <el-button link type="danger" @click="remove(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import api from '../api'

const tasks = ref([])
const loading = ref(false)
let timer = null

function statusLabel(status) {
  return {
    queued: '排队中', running: '执行中', cancel_requested: '取消请求已提交',
    cancelled: '已取消', completed: '已完成', failed: '失败', interrupted: '中断',
  }[status] || status
}

function statusType(status) {
  return {
    queued: 'info', running: 'primary', cancel_requested: 'warning',
    cancelled: 'warning', completed: 'success', failed: 'danger', interrupted: 'danger',
  }[status] || 'info'
}

function percent(row) {
  if (!row.input_point_total) return row.status === 'completed' ? 100 : 0
  return Math.round((row.input_point_done / row.input_point_total) * 100)
}

function fmt(value) {
  return value ? new Date(value + 'Z').toLocaleString() : '-'
}

async function load() {
  try {
    tasks.value = await api.listTasks()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

async function cancel(row) {
  try {
    await api.cancelTask(row.id)
    ElMessage.success('已提交取消请求，Worker 会停止安排新探测并保留已有结果')
    await load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(`删除任务 ${row.id.slice(0, 10)}？`, '确认', { type: 'warning' })
    await api.deleteTask(row.id)
    await load()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

onMounted(() => {
  load()
  timer = setInterval(load, 3000)
})
onBeforeUnmount(() => timer && clearInterval(timer))
</script>

<style scoped>
.card-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.mono { font-family: Consolas, monospace; }
.chip { margin-right: 4px; }
.phase { font-size: 11px; color: #909399; }
</style>