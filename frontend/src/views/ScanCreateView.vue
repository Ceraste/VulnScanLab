<template>
  <div>
    <PageHeader title="新建扫描" desc="按步骤配置检测任务；右侧实时汇总配置与风险提示，确认授权后提交到 Worker 队列。" />

    <div class="layout">
      <!-- 左：配置 -->
      <div class="panel form-panel">
        <div class="stepper">
          <div v-for="(s, i) in steps" :key="s.key" class="step"
               :class="{ active: step === i, done: stepDone(i) && step !== i }" @click="step = i">
            <div class="circle">
              <el-icon v-if="stepDone(i) && step !== i"><Check /></el-icon>
              <template v-else>{{ i + 1 }}</template>
            </div>
            <div class="step-text">
              <div class="step-title">{{ s.title }}</div>
              <div class="step-sub">{{ s.sub }}</div>
            </div>
          </div>
        </div>

        <div class="panel-body body">
          <el-form label-position="top" class="form">
            <!-- 1 目标与模块 -->
            <section v-show="step === 0">
              <el-form-item label="扫描目标" required>
                <div class="target-select">
                  <el-select v-model="targetId" filterable placeholder="选择已登记的目标" class="grow" size="large">
                    <el-option v-for="t in targets" :key="t.id" :value="t.id" :label="t.name || t.base_url">
                      <div class="opt">
                        <span>{{ t.name || '未命名' }}</span>
                        <span class="mono muted">{{ t.base_url }}</span>
                      </div>
                    </el-option>
                  </el-select>
                  <el-button size="large" :icon="Plus" @click="$router.push('/targets?create=1')">添加目标</el-button>
                </div>
                <div v-if="target" class="target-info">
                  <span><el-icon><Link /></el-icon><span class="mono">{{ target.base_url }}</span></span>
                  <span>允许主机：
                    <span v-for="(h, i) in target.allowed_hosts" :key="i" class="mono chip">{{ h.host }}{{ h.port ? ':' + h.port : '' }}</span>
                  </span>
                  <span>路径前缀：<span class="mono">{{ (target.allowed_path_prefixes || []).join(', ') || '/' }}</span></span>
                </div>
              </el-form-item>

              <el-form-item required>
                <template #label>
                  检测模块 <span class="muted small">（已选 {{ modules.length }} 个）</span>
                </template>
                <div class="module-grid">
                  <div v-for="p in pluginCards" :key="p.name" class="module-card"
                       :class="{ on: modules.includes(p.name), disabled: !p.implemented }"
                       @click="toggleModule(p)">
                    <div class="m-icon"><el-icon :size="20"><component :is="moduleIcons[p.name] || Aim" /></el-icon></div>
                    <div class="m-body">
                      <div class="m-title">
                        {{ p.label }}
                        <span class="m-short">{{ p.short }}</span>
                        <el-tag v-if="!p.implemented" size="small" type="info">未实现</el-tag>
                      </div>
                      <div class="m-desc">{{ p.desc }}</div>
                    </div>
                    <div class="m-check"><el-icon v-if="modules.includes(p.name)"><Check /></el-icon></div>
                  </div>
                </div>
              </el-form-item>

              <el-form-item label="入口 URL（可选）">
                <el-input v-model="entryRaw" type="textarea" :rows="3"
                          placeholder="留空使用目标基础 URL；多个入口用换行分隔" />
              </el-form-item>
            </section>

            <!-- 2 认证 -->
            <section v-show="step === 1">
              <el-alert type="info" :closable="false" show-icon class="mb">
                <template #title>只需填写用户名和密码，扫描器会自动发现登录表单、识别字段并验证是否进入业务页。</template>
                权限最高的账号作为主账号用于采集与常规检测；更低权限的账号用于越权比对。凭据只随任务提交，API 与报告中均脱敏。
              </el-alert>

              <div class="acc-table">
                <div class="acc-row head">
                  <span class="c-name">名称</span><span class="c-user">用户名</span>
                  <span class="c-pass">密码</span><span class="c-level">权限等级</span><span class="c-op" />
                </div>
                <div v-for="(acc, idx) in accounts" :key="idx" class="acc-row">
                  <el-input v-model="acc.name" placeholder="admin" class="c-name" />
                  <el-input v-model="acc.username" placeholder="用户名" autocomplete="off" class="c-user" />
                  <el-input v-model="acc.password" type="password" show-password placeholder="密码"
                            autocomplete="new-password" class="c-pass" />
                  <el-select v-model="acc.level" class="c-level">
                    <el-option label="高（管理员）" value="high" />
                    <el-option label="中" value="medium" />
                    <el-option label="低（普通用户）" value="low" />
                  </el-select>
                  <span class="c-op">
                    <el-button text type="danger" :icon="Delete" :disabled="accounts.length === 1"
                               @click="accounts.splice(idx, 1)" />
                  </span>
                </div>
              </div>
              <div class="acc-actions">
                <el-button :icon="Plus" @click="addAccount">添加账号</el-button>
                <el-button :icon="Connection" :loading="authTesting" :disabled="!target" @click="testLogins">
                  测试登录
                </el-button>
                <span v-if="!target" class="muted small">先在第 1 步选择目标</span>
              </div>

              <div v-if="authResults.length" class="auth-results">
                <div v-for="(r, i) in authResults" :key="i" class="auth-result" :class="r.ok ? 'ok' : 'fail'">
                  <el-icon><component :is="r.ok ? SuccessFilled : CircleCloseFilled" /></el-icon>
                  <b>{{ r.name }}</b>
                  <span v-if="r.ok">登录成功 · Cookie：<span class="mono">{{ (r.cookie_names || []).join(', ') || '无' }}</span></span>
                  <span v-else>{{ r.detail }}</span>
                </div>
              </div>

              <el-alert v-if="modules.includes('authz') && !authzReady" type="warning" :closable="false" show-icon class="mt"
                        title="越权检测需要「一个较高权限账号 + 一个更低权限账号」，请至少添加两个不同权限等级的账号。" />
              <el-alert v-else-if="authzReady && !modules.includes('authz')" type="success" :closable="false" show-icon class="mt">
                <template #title>
                  已具备越权检测条件。<el-button link type="primary" @click="modules.push('authz')">启用「越权访问」模块</el-button>
                </template>
              </el-alert>
            </section>

            <!-- 3 采集与安全 -->
            <section v-show="step === 2">
              <div class="group-title">采集范围</div>
              <el-row :gutter="16">
                <el-col :span="8">
                  <el-form-item label="爬取深度"><el-input-number v-model="limits.depth" :min="0" :max="5" class="full" /></el-form-item>
                </el-col>
                <el-col :span="8">
                  <el-form-item label="最多页数"><el-input-number v-model="limits.maxPages" :min="1" :max="200" class="full" /></el-form-item>
                </el-col>
                <el-col :span="8">
                  <el-form-item label="JS 渲染采集（SPA）">
                    <el-switch v-model="limits.renderJs" />
                    <span class="muted small ml">Playwright 渲染 + 抓取 XHR</span>
                  </el-form-item>
                </el-col>
              </el-row>

              <div class="group-title">速率与预算</div>
              <el-row :gutter="16">
                <el-col :span="8">
                  <el-form-item label="请求预算（次）">
                    <el-input-number v-model="limits.budget" :min="50" :max="20000" :step="50" class="full" />
                  </el-form-item>
                </el-col>
                <el-col :span="8">
                  <el-form-item label="速率（请求/秒）">
                    <el-input-number v-model="limits.rate" :min="0.5" :max="50" :step="0.5" :precision="1" class="full" />
                  </el-form-item>
                </el-col>
                <el-col :span="8">
                  <el-form-item label="显式代理">
                    <el-input v-model="limits.proxy" placeholder="http://127.0.0.1:8080" clearable />
                  </el-form-item>
                </el-col>
              </el-row>
              <div class="muted small estimate">
                预计最长耗时约 <b>{{ estimate }}</b>（预算 ÷ 速率，不含浏览器验证）。系统代理不会被读取，只有这里显式填写才生效。
              </div>

              <div class="group-title">副作用控制</div>
              <el-form-item label="放行的写路径（前缀匹配）">
                <el-input v-model="limits.allowPaths" placeholder="/search, /api/query  —— 只读的 POST 查询接口，或上传/CSRF 需要的提交路径" />
              </el-form-item>
              <div class="danger-box" :class="{ on: limits.allowStateful }">
                <el-switch v-model="limits.allowStateful" style="--el-switch-on-color: var(--vs-danger)" />
                <div>
                  <div class="danger-title">允许全部写操作</div>
                  <div class="small">会向增删改接口发送探测请求，可能造成真实数据变更。仅用于可回滚的本地靶场。</div>
                </div>
              </div>

              <div class="group-title">
                接口导入（可选）
                <span class="muted small">OpenAPI / Swagger JSON 或浏览器导出的 HAR，转换为请求模板一并探测</span>
              </div>
              <el-upload drag :auto-upload="false" :show-file-list="false" accept=".json,.har" :on-change="onImportFile">
                <el-icon class="upload-icon"><UploadFilled /></el-icon>
                <div>拖拽文件到此处，或 <em>点击选择</em></div>
                <template #tip>
                  <div class="muted small mt-4">上传接口一般不会被爬虫采集，需要通过此处或模板显式提供。</div>
                </template>
              </el-upload>
              <div v-if="templates.length" class="tpl">
                <div class="tpl-head">
                  <span>已导入 <b>{{ templates.length }}</b> 个请求模板</span>
                  <el-button link type="danger" @click="templates = []">清空</el-button>
                </div>
                <el-table :data="templates" size="small" max-height="240">
                  <el-table-column label="方法" width="80">
                    <template #default="{ row }"><span class="method" :class="row.method">{{ row.method }}</span></template>
                  </el-table-column>
                  <el-table-column label="URL" min-width="260" show-overflow-tooltip>
                    <template #default="{ row }"><span class="mono">{{ row.url }}</span></template>
                  </el-table-column>
                  <el-table-column label="参数" width="70">
                    <template #default="{ row }">{{ row.parameters?.length || 0 }}</template>
                  </el-table-column>
                  <el-table-column width="60">
                    <template #default="{ $index }">
                      <el-button text type="danger" :icon="Delete" @click="templates.splice($index, 1)" />
                    </template>
                  </el-table-column>
                </el-table>
              </div>
            </section>

            <!-- 4 模块选项 -->
            <section v-show="step === 3">
              <el-empty v-if="!modules.length" description="尚未选择检测模块" :image-size="70" />

              <div v-if="modules.includes('sqli')" class="opt-card">
                <div class="opt-head"><el-icon><Coin /></el-icon>SQL 注入</div>
                <el-form-item label="时间盲注">
                  <el-switch v-model="opts.sqliTimeBased" />
                  <span class="muted small ml">用于真假响应完全一致的页面，会显著变慢</span>
                </el-form-item>
                <el-form-item v-if="opts.sqliTimeBased" label="延迟秒数">
                  <el-input-number v-model="opts.sqliTimeDelay" :min="1" :max="10" />
                </el-form-item>
              </div>

              <div v-if="modules.includes('xss')" class="opt-card">
                <div class="opt-head"><el-icon><Document /></el-icon>跨站脚本 XSS</div>
                <el-form-item label="DOM 运行时验证">
                  <el-switch v-model="opts.xssDom" />
                  <span class="muted small ml">Hook innerHTML / document.write / eval / location</span>
                </el-form-item>
                <el-form-item label="存储型检测">
                  <el-switch v-model="opts.xssStored" />
                  <span class="muted small ml">提交 → 回读 → 浏览器验证，需要放行提交路径</span>
                </el-form-item>
                <el-form-item v-if="opts.xssStored" label="回读地址">
                  <el-input v-model="opts.xssStoredRead" placeholder="留空使用表单所在页" />
                </el-form-item>
              </div>

              <div v-if="modules.includes('upload')" class="opt-card">
                <div class="opt-head"><el-icon><Upload /></el-icon>文件上传 <el-tag size="small" type="danger" effect="plain">必填</el-tag></div>
                <el-row :gutter="16">
                  <el-col :span="12">
                    <el-form-item label="业务允许类型" required>
                      <el-input v-model="opts.uploadAllowed" placeholder=".png, .pdf" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="12">
                    <el-form-item label="不允许类型">
                      <el-input v-model="opts.uploadBlocked" placeholder=".php, .jsp（留空用内置列表）" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="12">
                    <el-form-item label="结果地址模板">
                      <el-input v-model="opts.uploadResult" placeholder="/uploads/{name}" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="12">
                    <el-form-item label="清理地址模板">
                      <el-input v-model="opts.uploadCleanup" placeholder="/file/delete?name={name}" />
                    </el-form-item>
                  </el-col>
                </el-row>
              </div>

              <div v-if="modules.includes('csrf')" class="opt-card">
                <div class="opt-head"><el-icon><Promotion /></el-icon>CSRF <el-tag size="small" type="danger" effect="plain">必填</el-tag></div>
                <el-row :gutter="16">
                  <el-col :span="12">
                    <el-form-item label="状态页地址" required>
                      <el-input v-model="opts.csrfRead" placeholder="https://target/account" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="12">
                    <el-form-item label="探针字段" required>
                      <el-input v-model="opts.csrfProbe" placeholder="email" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="12">
                    <el-form-item label="令牌字段">
                      <el-input v-model="opts.csrfToken" placeholder="csrf_token（可留空）" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="12">
                    <el-form-item label="Cookie SameSite">
                      <el-select v-model="opts.csrfSameSite" clearable placeholder="自动检测" class="full">
                        <el-option label="Lax（跨站不带 Cookie）" value="lax" />
                        <el-option label="Strict" value="strict" />
                        <el-option label="None" value="none" />
                      </el-select>
                    </el-form-item>
                  </el-col>
                </el-row>
              </div>

              <div v-if="modules.includes('ssrf')" class="opt-card">
                <div class="opt-head"><el-icon><Share /></el-icon>SSRF</div>
                <el-row :gutter="16">
                  <el-col :span="8">
                    <el-form-item label="等待回调（秒）">
                      <el-input-number v-model="opts.ssrfWait" :min="1" :max="15" class="full" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="16">
                    <el-form-item label="外部反连地址">
                      <el-input v-model="opts.oobBase" placeholder="https://your-oob.example（远程目标需要）" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="24">
                    <el-form-item label="轮询地址">
                      <el-input v-model="opts.oobPoll" placeholder="https://your-oob.example/poll?token={token}" />
                    </el-form-item>
                  </el-col>
                </el-row>
              </div>

              <div v-if="modules.includes('authz')" class="opt-card">
                <div class="opt-head"><el-icon><Lock /></el-icon>越权访问</div>
                <el-row :gutter="16">
                  <el-col :span="8">
                    <el-form-item label="最多比对端点">
                      <el-input-number v-model="opts.authzMax" :min="1" :max="100" class="full" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="16">
                    <el-form-item label="相似度阈值（越高越严格，默认 0.95）">
                      <el-slider v-model="opts.authzThreshold" :min="0.5" :max="1" :step="0.01" show-input
                                 :show-input-controls="false" />
                    </el-form-item>
                  </el-col>
                  <el-col :span="24">
                    <el-form-item label="仅比对的路径前缀">
                      <el-input v-model="opts.authzPaths" placeholder="逗号分隔，可留空" />
                    </el-form-item>
                  </el-col>
                </el-row>
              </div>
            </section>

            <!-- 5 确认 -->
            <section v-show="step === 4">
              <el-descriptions :column="2" border>
                <el-descriptions-item label="目标">{{ target?.name || '-' }}</el-descriptions-item>
                <el-descriptions-item label="基础 URL"><span class="mono">{{ target?.base_url || '-' }}</span></el-descriptions-item>
                <el-descriptions-item label="检测模块" :span="2">
                  <el-tag v-for="m in modules" :key="m" class="chip-tag">{{ moduleLabel(m) }}</el-tag>
                  <span v-if="!modules.length" class="muted">未选择</span>
                </el-descriptions-item>
                <el-descriptions-item label="入口 URL" :span="2">
                  <span class="mono">{{ entryUrls.join('  ') || '使用基础 URL' }}</span>
                </el-descriptions-item>
                <el-descriptions-item label="测试账号">{{ validAccounts.length }} 个</el-descriptions-item>
                <el-descriptions-item label="请求模板">{{ templates.length }} 个</el-descriptions-item>
              </el-descriptions>
              <div class="group-title">提交的 limits（密码已遮盖）</div>
              <pre class="code">{{ previewJson }}</pre>
            </section>
          </el-form>
        </div>

        <div class="footer">
          <el-button :disabled="step === 0" :icon="ArrowLeft" @click="step--">上一步</el-button>
          <div class="grow" />
          <el-button v-if="step < steps.length - 1" type="primary" @click="next">
            下一步<el-icon class="el-icon--right"><ArrowRight /></el-icon>
          </el-button>
        </div>
      </div>

      <!-- 右：汇总 -->
      <aside class="summary">
        <div class="panel">
          <div class="panel-head"><div class="panel-title"><el-icon><Tickets /></el-icon>配置汇总</div></div>
          <div class="panel-body">
            <dl class="kv">
              <dt>目标</dt><dd class="ellipsis">{{ target?.name || '未选择' }}</dd>
              <dt>模块</dt>
              <dd>
                <span v-for="m in modules" :key="m" class="mini-tag">{{ moduleShort(m) }}</span>
                <span v-if="!modules.length" class="muted">未选择</span>
              </dd>
              <dt>账号</dt><dd>{{ validAccounts.length ? `${validAccounts.length} 个` : '无需登录' }}</dd>
              <dt>深度/页数</dt><dd>{{ limits.depth }} / {{ limits.maxPages }}</dd>
              <dt>预算/速率</dt><dd>{{ limits.budget }} 次 · {{ limits.rate }} req/s</dd>
              <dt>写操作</dt>
              <dd>
                <span v-if="limits.allowStateful" class="c-danger">全部允许</span>
                <span v-else-if="allowPaths.length">放行 {{ allowPaths.length }} 个路径</span>
                <span v-else class="c-ok">只读（默认）</span>
              </dd>
            </dl>

            <div v-if="warnings.length" class="warns">
              <div v-for="(w, i) in warnings" :key="i" class="warn" :class="`lv-${w.level}`">
                <el-icon><component :is="w.level === 'error' ? CircleCloseFilled : WarningFilled" /></el-icon>
                <span>{{ w.text }}</span>
              </div>
            </div>

            <el-checkbox v-model="authorized" class="authz-check">
              我确认已获得该目标的书面授权，或其为本地靶场
            </el-checkbox>
            <el-button type="primary" size="large" class="submit" :loading="saving" :disabled="!canSubmit"
                       :icon="Promotion" @click="submit">
              创建扫描任务
            </el-button>
            <div v-if="!canSubmit" class="muted small center">{{ blockReason }}</div>
          </div>
        </div>
      </aside>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  Plus, Link, Check, Aim, Delete, Connection, SuccessFilled, CircleCloseFilled, WarningFilled,
  UploadFilled, Coin, Document, Upload, Promotion, Share, Lock, ArrowLeft, ArrowRight, Tickets,
} from '@element-plus/icons-vue'
import api from '../api'
import PageHeader from '../components/PageHeader.vue'
import { MODULES, errMsg, moduleLabel, moduleShort, splitList } from '../utils/format'

const route = useRoute()
const router = useRouter()

const steps = [
  { key: 'target', title: '目标与模块', sub: '扫描什么' },
  { key: 'auth', title: '认证账号', sub: '可选' },
  { key: 'crawl', title: '采集与安全', sub: '范围 · 限速' },
  { key: 'opts', title: '模块选项', sub: '按需配置' },
  { key: 'confirm', title: '确认提交', sub: '检查配置' },
]
const moduleIcons = { sqli: Coin, xss: Document, upload: Upload, csrf: Promotion, ssrf: Share, authz: Lock }

const step = ref(0)
const targets = ref([])
const plugins = ref([])
const targetId = ref('')
const modules = ref(['sqli', 'xss'])
const entryRaw = ref('')
const accounts = ref([{ name: 'primary', username: '', password: '', level: 'high' }])
const authTesting = ref(false)
const authResults = ref([])
const templates = ref([])
const authorized = ref(false)
const saving = ref(false)

const limits = reactive({
  depth: 2, maxPages: 30, budget: 800, rate: 2, proxy: '', renderJs: false,
  allowPaths: '', allowStateful: false,
})
const opts = reactive({
  sqliTimeBased: false, sqliTimeDelay: 3,
  xssDom: true, xssStored: false, xssStoredRead: '',
  uploadAllowed: '', uploadBlocked: '', uploadResult: '', uploadCleanup: '',
  csrfRead: '', csrfProbe: '', csrfToken: '', csrfSameSite: '',
  ssrfWait: 3, oobBase: '', oobPoll: '',
  authzMax: 20, authzThreshold: 0.95, authzPaths: '',
})

const target = computed(() => targets.value.find((t) => t.id === targetId.value) || null)
const entryUrls = computed(() => splitList(entryRaw.value, '\n'))
const allowPaths = computed(() => splitList(limits.allowPaths))
const validAccounts = computed(() => accounts.value.filter((a) => a.username && a.password))

const pluginCards = computed(() => {
  const list = plugins.value.length
    ? plugins.value
    : Object.keys(MODULES).map((name) => ({ name, implemented: true }))
  return list.map((p) => ({
    ...p,
    label: MODULES[p.name]?.label || p.title || p.name,
    short: MODULES[p.name]?.short || p.name,
    desc: MODULES[p.name]?.desc || p.title || '',
  }))
})

const authzReady = computed(() => {
  const order = { high: 3, medium: 2, low: 1 }
  const levels = validAccounts.value.map((a) => order[a.level] || 0)
  if (!levels.length) return false
  const top = Math.max(...levels)
  return levels.some((l) => l < top)
})

const estimate = computed(() => {
  const sec = Math.round(limits.budget / (limits.rate || 1))
  if (sec < 60) return `${sec} 秒`
  if (sec < 3600) return `${Math.round(sec / 60)} 分钟`
  return `${(sec / 3600).toFixed(1)} 小时`
})

const isLoopback = computed(() => {
  try {
    const h = new URL(target.value?.base_url || '').hostname
    return ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(h)
  } catch (e) {
    return false
  }
})

const warnings = computed(() => {
  const out = []
  const m = modules.value
  if (!target.value) out.push({ level: 'error', text: '尚未选择扫描目标' })
  if (!m.length) out.push({ level: 'error', text: '至少选择一个检测模块' })
  if (m.includes('authz') && !authzReady.value) out.push({ level: 'error', text: '越权检测需要高、低两种权限账号' })
  if (m.includes('upload') && !opts.uploadAllowed.trim()) out.push({ level: 'warn', text: '文件上传未填写业务允许类型，该模块将被跳过' })
  if (m.includes('csrf') && (!opts.csrfRead.trim() || !opts.csrfProbe.trim())) out.push({ level: 'warn', text: 'CSRF 未填写状态页与探针字段，该模块将被跳过' })
  if ((m.includes('upload') || m.includes('csrf')) && !allowPaths.value.length && !limits.allowStateful) {
    out.push({ level: 'warn', text: '上传 / CSRF 需向写接口发请求，请在「放行的写路径」中加入对应路径' })
  }
  if (m.includes('ssrf') && target.value && !isLoopback.value && !opts.oobBase.trim()) {
    out.push({ level: 'warn', text: 'SSRF 本地回调仅对回环目标有效，远程目标请配置外部反连地址' })
  }
  if (limits.allowStateful) out.push({ level: 'warn', text: '已允许全部写操作：可能修改目标真实数据' })
  return out
})

const canSubmit = computed(() => !warnings.value.some((w) => w.level === 'error') && authorized.value)
const blockReason = computed(() => {
  const err = warnings.value.find((w) => w.level === 'error')
  if (err) return err.text
  if (!authorized.value) return '请勾选授权确认'
  return ''
})

function stepDone(i) {
  if (i === 0) return !!target.value && modules.value.length > 0
  if (i === 1) return validAccounts.value.length > 0
  return i < step.value
}

function next() {
  if (step.value === 0 && !target.value) return ElMessage.warning('请先选择扫描目标')
  if (step.value === 0 && !modules.value.length) return ElMessage.warning('请至少选择一个检测模块')
  step.value++
}

function toggleModule(p) {
  if (!p.implemented) return
  const i = modules.value.indexOf(p.name)
  if (i >= 0) modules.value.splice(i, 1)
  else modules.value.push(p.name)
}

function addAccount() {
  accounts.value.push({ name: `account${accounts.value.length + 1}`, username: '', password: '', level: 'low' })
}

async function testLogins() {
  if (!validAccounts.value.length) return ElMessage.warning('请先填写至少一个账号的用户名和密码')
  authTesting.value = true
  authResults.value = []
  try {
    for (const acc of validAccounts.value) {
      const name = acc.name || acc.username
      try {
        const res = await api.authTest(target.value.id, { username: acc.username, password: acc.password })
        authResults.value.push({ name, ...res })
      } catch (e) {
        authResults.value.push({ name, ok: false, detail: errMsg(e) })
      }
    }
  } finally {
    authTesting.value = false
  }
}

async function onImportFile(file) {
  try {
    const text = await file.raw.text()
    const doc = JSON.parse(text)
    const base = target.value?.base_url || ''
    let res
    if (doc?.log?.entries) res = await api.importHar(doc, base)
    else if (doc?.openapi || doc?.swagger || doc?.paths) res = await api.importOpenapi(doc, base)
    else throw new Error('无法识别的文件：需要 OpenAPI/Swagger JSON 或 HAR')
    templates.value = [...templates.value, ...(res.templates || [])]
    ElMessage.success(`从 ${file.name} 导入 ${res.count} 个请求模板`)
  } catch (e) {
    ElMessage.error(e instanceof SyntaxError ? '文件不是合法的 JSON' : errMsg(e))
  }
}

function buildLimits() {
  const out = {
    request_budget: limits.budget,
    rate_per_second: limits.rate,
    crawl_depth: limits.depth,
    crawl_max_pages: limits.maxPages,
  }
  if (limits.renderJs) out.render_js = true
  if (limits.proxy.trim()) out.proxy = limits.proxy.trim()
  if (allowPaths.value.length) out.allowed_stateful_paths = allowPaths.value
  if (limits.allowStateful) out.allow_stateful = true

  const accs = validAccounts.value.map((a) => ({
    name: a.name || a.username, username: a.username, password: a.password, level: a.level || 'low',
  }))
  if (accs.length) out.accounts = accs

  const m = modules.value
  if (m.includes('sqli') && opts.sqliTimeBased) {
    out.sqli_time_based = true
    out.sqli_time_delay = opts.sqliTimeDelay
  }
  if (m.includes('xss')) {
    out.xss_dom = opts.xssDom
    if (opts.xssStored) {
      out.xss_stored = true
      if (opts.xssStoredRead.trim()) out.xss_stored_read_path = opts.xssStoredRead.trim()
    }
  }
  if (m.includes('upload') && opts.uploadAllowed.trim()) {
    out.upload = {
      allowed_extensions: splitList(opts.uploadAllowed),
      blocked_extensions: splitList(opts.uploadBlocked),
      result_url_template: opts.uploadResult.trim(),
      cleanup_url_template: opts.uploadCleanup.trim(),
    }
  }
  if (m.includes('csrf') && opts.csrfRead.trim() && opts.csrfProbe.trim()) {
    out.csrf = {
      read_url: opts.csrfRead.trim(),
      probe_field: opts.csrfProbe.trim(),
      token_field: opts.csrfToken.trim(),
      origin: 'https://evil.example',
    }
    if (opts.csrfSameSite) out.csrf.cookie_samesite = opts.csrfSameSite
  }
  if (m.includes('ssrf')) {
    out.ssrf_wait_seconds = opts.ssrfWait
    if (opts.oobBase.trim()) out.oob = { base_url: opts.oobBase.trim(), poll_url: opts.oobPoll.trim() }
  }
  if (m.includes('authz')) {
    out.authz = { max_endpoints: opts.authzMax, similarity_threshold: opts.authzThreshold }
    const paths = splitList(opts.authzPaths)
    if (paths.length) out.authz.path_prefixes = paths
  }
  return out
}

const previewJson = computed(() => {
  const l = buildLimits()
  if (l.accounts) l.accounts = l.accounts.map((a) => ({ ...a, password: '******' }))
  return JSON.stringify(l, null, 2)
})

async function submit() {
  if (!canSubmit.value) return
  saving.value = true
  try {
    const task = await api.createTask({
      target_id: targetId.value,
      modules: modules.value,
      ...(entryUrls.value.length ? { entry_urls: entryUrls.value } : {}),
      ...(templates.value.length ? { request_templates: templates.value } : {}),
      limits: buildLimits(),
    })
    ElMessage.success('任务已入队，Worker 将按顺序执行')
    router.push(`/tasks/${task.id}`)
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    saving.value = false
  }
}

watch(targetId, () => { authResults.value = [] })

onMounted(async () => {
  try {
    const [tg, pl] = await Promise.all([api.listTargets(), api.listPlugins().catch(() => [])])
    targets.value = tg
    plugins.value = pl
    const q = route.query.target
    if (q && tg.some((t) => t.id === q)) targetId.value = q
    else if (tg.length === 1) targetId.value = tg[0].id
  } catch (e) {
    ElMessage.error(errMsg(e))
  }
})
</script>

<style scoped>
.layout { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 16px; align-items: start; }
@media (max-width: 1100px) { .layout { grid-template-columns: 1fr; } }

.form-panel { display: flex; flex-direction: column; }
.stepper {
  display: flex; gap: 4px; padding: 14px 14px 0; border-bottom: 1px solid var(--vs-border); overflow-x: auto;
}
.step {
  flex: 1; min-width: 130px; display: flex; gap: 10px; align-items: center; cursor: pointer;
  padding: 10px 10px 14px; border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.step:hover .step-title { color: var(--vs-accent); }
.circle {
  flex: 0 0 auto; width: 28px; height: 28px; border-radius: 50%;
  display: flex; align-items: center; justify-content: center; font-weight: 600; font-size: 13px;
  border: 1.5px solid var(--vs-border-strong); color: var(--vs-muted); background: var(--vs-surface);
}
.step.active { border-bottom-color: var(--vs-accent); }
.step.active .circle { background: var(--vs-accent); border-color: var(--vs-accent); color: #fff; }
.step.done .circle { background: var(--el-color-success-light-9); border-color: var(--vs-ok); color: var(--vs-ok); }
.step-title { font-weight: 600; font-size: 13.5px; white-space: nowrap; }
.step-sub { font-size: 11.5px; color: var(--vs-muted); white-space: nowrap; }

.body { min-height: 440px; padding: 20px 22px; }
.form :deep(.el-form-item__label) { font-weight: 500; }
.footer { display: flex; gap: 8px; padding: 14px 22px; border-top: 1px solid var(--vs-border); background: var(--vs-surface-2); border-radius: 0 0 var(--vs-radius) var(--vs-radius); }

.target-select { display: flex; gap: 8px; width: 100%; }
.opt { display: flex; justify-content: space-between; gap: 16px; }
.target-info {
  display: flex; flex-wrap: wrap; gap: 6px 18px; width: 100%; margin-top: 10px; padding: 10px 12px;
  border-radius: 8px; background: var(--vs-surface-2); border: 1px dashed var(--vs-border-strong);
  font-size: 12.5px; color: var(--vs-text-2);
}
.target-info > span { display: inline-flex; align-items: center; gap: 4px; }
.chip { padding: 0 6px; margin-right: 4px; border-radius: 4px; background: var(--vs-surface-3); }

.module-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 10px; width: 100%; }
.module-card {
  position: relative; display: flex; gap: 12px; padding: 14px; cursor: pointer;
  border: 1.5px solid var(--vs-border); border-radius: 10px; background: var(--vs-surface);
  transition: border-color 0.15s, background 0.15s, box-shadow 0.15s; line-height: 1.5;
}
.module-card:hover { border-color: var(--el-color-primary-light-5); }
.module-card.on { border-color: var(--vs-accent); background: var(--vs-accent-soft); box-shadow: 0 0 0 3px color-mix(in srgb, var(--vs-accent) 12%, transparent); }
.module-card.disabled { opacity: 0.5; cursor: not-allowed; }
.m-icon {
  flex: 0 0 38px; height: 38px; border-radius: 9px; display: flex; align-items: center; justify-content: center;
  color: var(--vs-accent); background: color-mix(in srgb, var(--vs-accent) 12%, transparent);
}
.on .m-icon { color: #fff; background: var(--vs-accent); }
.m-body { min-width: 0; flex: 1; }
.m-title { font-weight: 600; display: flex; align-items: center; gap: 6px; }
.m-short { font-size: 11px; font-weight: 500; color: var(--vs-muted); font-family: var(--vs-font-mono); }
.m-desc { font-size: 12px; color: var(--vs-text-2); margin-top: 2px; }
.m-check {
  position: absolute; top: 10px; right: 10px; width: 18px; height: 18px; border-radius: 50%;
  display: flex; align-items: center; justify-content: center; font-size: 12px;
  border: 1.5px solid var(--vs-border-strong);
}
.on .m-check { background: var(--vs-accent); border-color: var(--vs-accent); color: #fff; }

.mb { margin-bottom: 16px; }
.mt { margin-top: 14px; }
.mt-4 { margin-top: 4px; }
.ml { margin-left: 10px; }
.full { width: 100%; }

.acc-table { display: flex; flex-direction: column; gap: 8px; }
.acc-row { display: flex; gap: 8px; align-items: center; }
.acc-row.head { font-size: 12px; color: var(--vs-muted); }
.c-name { flex: 0 0 130px; }
.c-user, .c-pass { flex: 1; min-width: 0; }
.c-level { flex: 0 0 150px; }
.c-op { flex: 0 0 36px; }
.acc-actions { display: flex; gap: 8px; align-items: center; margin-top: 12px; }
.auth-results { margin-top: 12px; display: flex; flex-direction: column; gap: 6px; }
.auth-result { display: flex; align-items: center; gap: 8px; font-size: 13px; padding: 8px 12px; border-radius: 8px; }
.auth-result.ok { color: var(--vs-ok); background: var(--el-color-success-light-9); }
.auth-result.fail { color: var(--vs-danger); background: var(--el-color-danger-light-9); }

.group-title { font-weight: 600; font-size: 14px; margin: 6px 0 12px; display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; }
.group-title:not(:first-child) { margin-top: 22px; padding-top: 18px; border-top: 1px dashed var(--vs-border); }
.estimate { margin-top: -6px; }
.danger-box {
  display: flex; gap: 14px; align-items: center; padding: 12px 14px; border-radius: 10px;
  border: 1px solid var(--vs-border); background: var(--vs-surface-2); color: var(--vs-text-2);
}
.danger-box.on { border-color: var(--vs-danger); background: var(--el-color-danger-light-9); color: var(--vs-danger); }
.danger-title { font-weight: 600; color: var(--vs-text); }
.danger-box.on .danger-title { color: var(--vs-danger); }
.upload-icon { font-size: 36px; color: var(--vs-muted); margin-bottom: 6px; }
.tpl { margin-top: 12px; border: 1px solid var(--vs-border); border-radius: 8px; overflow: hidden; }
.tpl-head { display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; background: var(--vs-surface-2); font-size: 13px; }
.method { font-family: var(--vs-font-mono); font-weight: 700; font-size: 12px; color: var(--vs-ok); }
.method.POST { color: var(--el-color-warning); }
.method.PUT, .method.PATCH { color: var(--vs-sev-low); }
.method.DELETE { color: var(--vs-danger); }

.opt-card { border: 1px solid var(--vs-border); border-radius: 10px; padding: 14px 16px 2px; margin-bottom: 12px; }
.opt-head { font-weight: 600; display: flex; align-items: center; gap: 8px; margin-bottom: 12px; }
.opt-head .el-icon { color: var(--vs-accent); }
.chip-tag { margin: 2px 6px 2px 0; }

.summary { position: sticky; top: 76px; }
.kv { display: grid; grid-template-columns: 76px 1fr; gap: 10px 8px; margin: 0; font-size: 13px; }
.kv dt { color: var(--vs-muted); }
.kv dd { margin: 0; min-width: 0; }
.mini-tag {
  display: inline-block; padding: 0 6px; margin: 0 4px 4px 0; border-radius: 4px; font-size: 11.5px;
  font-family: var(--vs-font-mono); background: var(--vs-accent-soft); color: var(--vs-accent);
}
.c-danger { color: var(--vs-danger); font-weight: 600; }
.c-ok { color: var(--vs-ok); }
.warns { display: flex; flex-direction: column; gap: 6px; margin-top: 16px; }
.warn { display: flex; gap: 6px; align-items: flex-start; font-size: 12px; line-height: 1.5; padding: 7px 9px; border-radius: 6px; }
.warn .el-icon { margin-top: 2px; flex: 0 0 auto; }
.warn.lv-warn { color: #b35c00; background: var(--el-color-warning-light-9); }
.warn.lv-error { color: var(--vs-danger); background: var(--el-color-danger-light-9); }
html.dark .warn.lv-warn { color: #f5b25b; }
.authz-check { margin-top: 16px; white-space: normal; height: auto; align-items: flex-start; }
.authz-check :deep(.el-checkbox__label) { font-size: 12.5px; line-height: 1.5; }
.submit { width: 100%; margin-top: 12px; }
.center { text-align: center; margin-top: 8px; }
</style>
