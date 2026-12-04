<template>
  <div class="stat-card" :class="{ clickable: !!to }" @click="to && $router.push(to)">
    <div class="icon" :style="{ '--c': color }">
      <el-icon :size="20"><component :is="icon" /></el-icon>
    </div>
    <div class="body">
      <div class="label">{{ label }}</div>
      <div class="value">
        {{ value }}<span v-if="unit" class="unit">{{ unit }}</span>
      </div>
      <div v-if="sub" class="sub">{{ sub }}</div>
    </div>
  </div>
</template>

<script setup>
defineProps({
  label: String,
  value: [String, Number],
  unit: String,
  sub: String,
  icon: [Object, Function],
  color: { type: String, default: 'var(--vs-accent)' },
  to: String,
})
</script>

<style scoped>
.stat-card {
  display: flex; gap: 14px; align-items: flex-start;
  background: var(--vs-surface); border: 1px solid var(--vs-border);
  border-radius: var(--vs-radius); padding: 16px 18px; box-shadow: var(--vs-shadow);
  transition: transform 0.15s, box-shadow 0.15s; height: 100%;
}
.stat-card.clickable { cursor: pointer; }
.stat-card.clickable:hover { transform: translateY(-2px); box-shadow: var(--vs-shadow-lg); }
.icon {
  flex: 0 0 auto; width: 40px; height: 40px; border-radius: 10px;
  display: flex; align-items: center; justify-content: center;
  color: var(--c); background: color-mix(in srgb, var(--c) 12%, transparent);
}
.body { min-width: 0; }
.label { font-size: 12.5px; color: var(--vs-muted); }
.value { font-size: 26px; font-weight: 700; line-height: 1.25; margin-top: 2px; font-variant-numeric: tabular-nums; }
.unit { font-size: 13px; font-weight: 500; color: var(--vs-muted); margin-left: 4px; }
.sub { font-size: 12px; color: var(--vs-text-2); margin-top: 2px; }
</style>
