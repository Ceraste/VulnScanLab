<template>
  <span class="status-badge" :class="[`t-${info.type}`, { live: active }]">
    <i class="dot" />{{ info.label }}
  </span>
</template>

<script setup>
import { computed } from 'vue'
import { ACTIVE_STATUSES, taskStatus } from '../utils/format'

const props = defineProps({ status: { type: String, default: '' } })
const info = computed(() => taskStatus(props.status))
const active = computed(() => ACTIVE_STATUSES.includes(props.status))
</script>

<style scoped>
.status-badge {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 500;
  line-height: 20px; white-space: nowrap;
  background: var(--el-color-info-light-9); color: var(--el-color-info);
}
.dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; }
.live .dot { animation: vs-pulse 1.6s infinite; }
.t-primary { background: var(--el-color-primary-light-9); color: var(--el-color-primary); }
.t-success { background: var(--el-color-success-light-9); color: var(--el-color-success); }
.t-warning { background: var(--el-color-warning-light-9); color: var(--el-color-warning); }
.t-danger { background: var(--el-color-danger-light-9); color: var(--el-color-danger); }
</style>
