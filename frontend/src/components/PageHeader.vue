<template>
  <div class="page-header">
    <div class="left">
      <div v-if="back" class="back" @click="$router.push(back)">
        <el-icon><ArrowLeft /></el-icon>{{ backText }}
      </div>
      <h1 class="title"><slot name="title">{{ title }}</slot></h1>
      <div v-if="desc || $slots.desc" class="desc"><slot name="desc">{{ desc }}</slot></div>
    </div>
    <div class="actions"><slot name="actions" /></div>
  </div>
</template>

<script setup>
import { ArrowLeft } from '@element-plus/icons-vue'

defineProps({
  title: String,
  desc: String,
  back: String,
  backText: { type: String, default: '返回' },
})
</script>

<style scoped>
.page-header {
  display: flex; justify-content: space-between; align-items: flex-end;
  gap: 16px; flex-wrap: wrap; margin-bottom: 18px;
}
.left { min-width: 0; }
.back {
  display: inline-flex; align-items: center; gap: 4px; cursor: pointer;
  font-size: 13px; color: var(--vs-muted); margin-bottom: 6px;
}
.back:hover { color: var(--vs-accent); }
.title {
  margin: 0; font-size: 22px; font-weight: 700; color: var(--vs-text);
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
}
.desc { margin-top: 6px; font-size: 13px; color: var(--vs-text-2); }
.actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
</style>
