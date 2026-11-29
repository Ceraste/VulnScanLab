<template>
  <el-container class="layout">
    <el-header class="header">
      <div class="brand">VulnScanLab<span class="tag">授权研究</span></div>
      <el-menu mode="horizontal" :default-active="active" router class="menu">
        <el-menu-item index="/tasks">任务</el-menu-item>
        <el-menu-item index="/targets">目标</el-menu-item>
      </el-menu>
      <div class="health">
        <el-tag v-if="health" type="success" size="small">API {{ health.version }}</el-tag>
        <el-tag v-if="health" :type="health.browser_available ? 'success' : 'warning'" size="small">
          浏览器 {{ health.browser_available ? '可用' : '不可用' }}
        </el-tag>
        <el-button v-if="health && health.auth_required" size="small" @click="tokenVisible = true">
          {{ token ? '令牌已设置' : '设置令牌' }}
        </el-button>
      </div>
    </el-header>
    <el-main>
      <router-view />
    </el-main>

    <el-dialog v-model="tokenVisible" title="API 访问令牌" width="420px">
      <el-input v-model="tokenInput" placeholder="X-API-Token" show-password />
      <div class="hint">后端启动时设置了 VULNSCAN_API_TOKEN 环境变量才需要填写。</div>
      <template #footer>
        <el-button @click="tokenVisible = false">取消</el-button>
        <el-button type="primary" @click="saveToken">保存</el-button>
      </template>
    </el-dialog>
  </el-container>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import api, { getApiToken, setApiToken } from './api'

const route = useRoute()
const health = ref(null)
const token = ref(getApiToken())
const tokenVisible = ref(false)
const tokenInput = ref(getApiToken())
const active = computed(() => (route.path.startsWith('/targets') ? '/targets' : '/tasks'))

function saveToken() {
  setApiToken(tokenInput.value.trim())
  token.value = tokenInput.value.trim()
  tokenVisible.value = false
  ElMessage.success('令牌已保存')
}

onMounted(async () => {
  try {
    health.value = await api.health()
  } catch (e) {
    health.value = null
  }
})
</script>

<style>
body { margin: 0; font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; }
.layout { min-height: 100vh; }
.header { display: flex; align-items: center; gap: 24px; border-bottom: 1px solid #e4e7ed; background: #fff; }
.brand { font-weight: 700; font-size: 17px; white-space: nowrap; }
.brand .tag { font-weight: 400; font-size: 11px; color: #909399; margin-left: 8px; }
.menu { flex: 1; border-bottom: none; }
.health { display: flex; gap: 8px; align-items: center; }
.hint { color: #909399; font-size: 12px; margin-top: 8px; }
.el-main { background: #f7f8fa; }
</style>