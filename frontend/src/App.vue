<template>
  <div class="shell" :class="{ collapsed }">
    <!-- 侧边栏 -->
    <aside class="sidebar">
      <div class="brand" @click="$router.push('/dashboard')">
        <div class="logo">
          <svg viewBox="0 0 32 32" width="22" height="22">
            <path d="M16 2l11 4v9c0 7-4.7 12.4-11 15C9.7 27.4 5 22 5 15V6z" fill="currentColor" />
            <path d="M11 16l3.5 3.5L21 13" stroke="#0e1525" stroke-width="2.6" fill="none"
                  stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
        <div v-show="!collapsed" class="brand-text">
          <div class="name">VulnScanLab</div>
          <div class="sub">Web 漏洞扫描系统</div>
        </div>
      </div>

      <nav class="nav">
        <router-link v-for="item in nav" :key="item.path" :to="item.path" class="nav-item"
                     :class="{ active: section === item.section }" :title="collapsed ? item.label : ''">
          <el-icon :size="18"><component :is="item.icon" /></el-icon>
          <span v-show="!collapsed" class="label">{{ item.label }}</span>
          <span v-if="item.badge && runningCount && !collapsed" class="badge">{{ runningCount }}</span>
        </router-link>
      </nav>

      <div v-show="!collapsed" class="side-foot">
        <div class="notice">
          <el-icon><WarningFilled /></el-icon>
          <span>仅限本地靶场或已获书面授权的目标</span>
        </div>
        <div class="ver">v{{ health?.version || '-' }}</div>
      </div>
    </aside>

    <!-- 主区域 -->
    <div class="main">
      <header class="topbar">
        <el-button text circle @click="toggleCollapse" :title="collapsed ? '展开菜单' : '收起菜单'">
          <el-icon :size="18"><component :is="collapsed ? Expand : Fold" /></el-icon>
        </el-button>
        <el-breadcrumb separator="/" class="crumbs">
          <el-breadcrumb-item :to="{ path: '/dashboard' }">首页</el-breadcrumb-item>
          <el-breadcrumb-item v-if="route.meta.parent" :to="{ path: route.meta.parent.path }">
            {{ route.meta.parent.title }}
          </el-breadcrumb-item>
          <el-breadcrumb-item>{{ route.meta.title }}</el-breadcrumb-item>
        </el-breadcrumb>

        <div class="spacer" />

        <div class="health">
          <el-tooltip :content="health ? `API 在线 · 版本 ${health.version}` : '无法连接后端 API'" placement="bottom">
            <span class="pill" :class="health ? 'ok' : 'bad'"><i />API</span>
          </el-tooltip>
          <el-tooltip v-if="health" placement="bottom"
                      :content="health.browser_available ? 'Playwright 浏览器可用：XSS 可执行确认' : '浏览器不可用：XSS 只能给出线索'">
            <span class="pill" :class="health.browser_available ? 'ok' : 'warn'"><i />浏览器</span>
          </el-tooltip>
        </div>

        <el-button v-if="health && health.auth_required" size="small" :type="token ? 'default' : 'warning'"
                   :icon="Key" @click="openToken">
          {{ token ? '令牌已设置' : '设置令牌' }}
        </el-button>
        <el-tooltip :content="isDark ? '切换亮色' : '切换暗色'" placement="bottom">
          <el-button text circle @click="toggleDark">
            <el-icon :size="17"><component :is="isDark ? Sunny : Moon" /></el-icon>
          </el-button>
        </el-tooltip>
        <el-button type="primary" :icon="Plus" @click="$router.push('/scan/new')">新建扫描</el-button>
      </header>

      <main class="content">
        <router-view v-slot="{ Component, route: r }">
          <transition name="fade" mode="out-in">
            <component :is="Component" :key="r.fullPath" />
          </transition>
        </router-view>
      </main>
    </div>

    <el-dialog v-model="tokenVisible" title="API 访问令牌" width="440px">
      <el-input v-model="tokenInput" placeholder="X-API-Token" show-password clearable />
      <div class="hint">后端启动时设置了 <code>VULNSCAN_API_TOKEN</code> 环境变量才需要填写，令牌仅保存在本机浏览器。</div>
      <template #footer>
        <el-button @click="tokenVisible = false">取消</el-button>
        <el-button type="primary" @click="saveToken">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  DataBoard, Aim, List, Monitor, Plus, Fold, Expand, Moon, Sunny, Key, WarningFilled,
} from '@element-plus/icons-vue'
import api, { getApiToken, setApiToken } from './api'

const route = useRoute()
const health = ref(null)
const token = ref(getApiToken())
const tokenVisible = ref(false)
const tokenInput = ref(getApiToken())
const collapsed = ref(localStorage.getItem('vulnscan_sidebar') === 'collapsed')
const isDark = ref(document.documentElement.classList.contains('dark'))
const runningCount = ref(0)
let timer = null

const nav = [
  { path: '/dashboard', label: '概览', icon: DataBoard, section: 'dashboard' },
  { path: '/scan/new', label: '新建扫描', icon: Aim, section: 'scan' },
  { path: '/tasks', label: '扫描任务', icon: List, section: 'tasks', badge: true },
  { path: '/targets', label: '目标管理', icon: Monitor, section: 'targets' },
]
const section = computed(() => route.meta.section)

function toggleCollapse() {
  collapsed.value = !collapsed.value
  localStorage.setItem('vulnscan_sidebar', collapsed.value ? 'collapsed' : 'open')
}

function toggleDark() {
  isDark.value = !isDark.value
  document.documentElement.classList.toggle('dark', isDark.value)
  localStorage.setItem('vulnscan_theme', isDark.value ? 'dark' : 'light')
}

function openToken() {
  tokenInput.value = getApiToken()
  tokenVisible.value = true
}

function saveToken() {
  setApiToken(tokenInput.value.trim())
  token.value = tokenInput.value.trim()
  tokenVisible.value = false
  ElMessage.success(token.value ? '令牌已保存' : '令牌已清除')
}

async function poll() {
  try {
    health.value = await api.health()
  } catch (e) {
    health.value = null
  }
  try {
    const tasks = await api.listTasks()
    runningCount.value = tasks.filter((t) => ['queued', 'running', 'cancel_requested'].includes(t.status)).length
  } catch (e) {
    runningCount.value = 0
  }
}

onMounted(() => {
  poll()
  timer = setInterval(poll, 15000)
})
onBeforeUnmount(() => timer && clearInterval(timer))
</script>

<style scoped>
.shell { display: flex; min-height: 100vh; }

/* ---------- sidebar ---------- */
.sidebar {
  position: fixed; inset: 0 auto 0 0; width: 224px; z-index: 20;
  display: flex; flex-direction: column;
  background: linear-gradient(180deg, var(--vs-sidebar) 0%, var(--vs-sidebar-2) 100%);
  color: var(--vs-sidebar-text);
  transition: width 0.2s ease;
}
.collapsed .sidebar { width: 64px; }
.brand {
  display: flex; align-items: center; gap: 10px; height: 60px; padding: 0 16px; cursor: pointer;
  border-bottom: 1px solid rgba(255, 255, 255, 0.06);
}
.logo {
  flex: 0 0 32px; width: 32px; height: 32px; border-radius: 8px;
  display: flex; align-items: center; justify-content: center;
  color: #7f97ff; background: rgba(79, 110, 247, 0.16);
}
.brand-text { white-space: nowrap; overflow: hidden; }
.brand .name { color: #fff; font-weight: 700; font-size: 15.5px; letter-spacing: 0.2px; }
.brand .sub { font-size: 11px; color: #6f7a93; margin-top: 1px; }

.nav { flex: 1; padding: 12px 10px; display: flex; flex-direction: column; gap: 4px; }
.nav-item {
  display: flex; align-items: center; gap: 12px; height: 40px; padding: 0 12px;
  border-radius: 8px; color: var(--vs-sidebar-text); font-size: 14px; white-space: nowrap;
  text-decoration: none !important; transition: background 0.15s, color 0.15s; position: relative;
}
.collapsed .nav-item { justify-content: center; padding: 0; }
.nav-item:hover { background: rgba(255, 255, 255, 0.06); color: #fff; }
.nav-item.active { background: rgba(79, 110, 247, 0.22); color: var(--vs-sidebar-active); }
.nav-item.active::before {
  content: ''; position: absolute; left: -10px; top: 9px; bottom: 9px; width: 3px;
  border-radius: 0 3px 3px 0; background: #6d8bff;
}
.nav-item .label { flex: 1; }
.badge {
  min-width: 20px; height: 18px; padding: 0 6px; border-radius: 9px; font-size: 11px;
  line-height: 18px; text-align: center; background: #4f6ef7; color: #fff;
}

.side-foot { padding: 14px; border-top: 1px solid rgba(255, 255, 255, 0.06); }
.notice {
  display: flex; gap: 8px; align-items: flex-start; font-size: 12px; line-height: 1.5;
  padding: 10px; border-radius: 8px; color: #f5c46b; background: rgba(245, 159, 0, 0.08);
}
.notice .el-icon { margin-top: 2px; flex: 0 0 auto; }
.ver { font-size: 11px; color: #5b6680; margin-top: 10px; text-align: center; }

/* ---------- main ---------- */
.main { flex: 1; min-width: 0; margin-left: 224px; transition: margin-left 0.2s ease; display: flex; flex-direction: column; }
.collapsed .main { margin-left: 64px; }
.topbar {
  position: sticky; top: 0; z-index: 10; height: 60px;
  display: flex; align-items: center; gap: 10px; padding: 0 20px 0 12px;
  background: color-mix(in srgb, var(--vs-surface) 86%, transparent);
  backdrop-filter: saturate(160%) blur(10px);
  border-bottom: 1px solid var(--vs-border);
}
.crumbs { margin-left: 4px; }
.spacer { flex: 1; }
.health { display: flex; gap: 6px; margin-right: 4px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px; height: 24px; padding: 0 10px;
  border-radius: 12px; font-size: 12px; background: var(--vs-surface-3); color: var(--vs-text-2); cursor: default;
}
.pill i { width: 7px; height: 7px; border-radius: 50%; background: var(--vs-muted); }
.pill.ok i { background: var(--vs-ok); box-shadow: 0 0 0 3px color-mix(in srgb, var(--vs-ok) 20%, transparent); }
.pill.warn i { background: var(--el-color-warning); }
.pill.bad i { background: var(--vs-danger); }
.pill.bad { color: var(--vs-danger); }

.content { padding: 22px 24px 40px; max-width: 1480px; width: 100%; margin: 0 auto; }
.hint { color: var(--vs-muted); font-size: 12px; margin-top: 10px; line-height: 1.6; }

@media (max-width: 900px) {
  .health { display: none; }
  .crumbs { display: none; }
}
</style>
