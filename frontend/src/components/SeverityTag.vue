<template>
  <span class="sev" :class="`sev-${level}`" :style="{ '--c': info.color || 'var(--vs-sev-info)' }">
    {{ info.label }}
  </span>
</template>

<script setup>
import { computed } from 'vue'
import { severity } from '../utils/format'

const props = defineProps({ level: { type: String, default: 'info' } })
const info = computed(() => severity(props.level))
</script>

<style scoped>
.sev {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 44px; padding: 1px 8px; border-radius: 4px;
  font-size: 12px; font-weight: 600; line-height: 20px; white-space: nowrap;
  color: var(--c);
  background: color-mix(in srgb, var(--c) 12%, transparent);
  border: 1px solid color-mix(in srgb, var(--c) 30%, transparent);
}
.sev-critical { color: #fff; background: var(--c); border-color: var(--c); }
</style>
