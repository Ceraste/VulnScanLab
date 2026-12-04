<template>
  <div v-loading="loading && !finding">
    <template v-if="finding">
      <PageHeader :back="`/tasks/${finding.task_id}`" back-text="返回所属任务">
        <template #title>
          <SeverityTag :level="finding.severity" />
          <span>{{ finding.title }}</span>
          <el-tag size="small" :type="findingStatus(finding.status).type">
            {{ findingStatus(finding.status).label }}
          </el-tag>
        </template>
        <template #desc>
          <span class="meta-line">
            <span>规则：<span class="mono">{{ finding.rule_id }}</span></span>
            <span>·</span>
            <span>类别：{{ moduleLabel(finding.category) }}</span>
            <span>·</span>
            <span>置信度：{{ confidenceLabel(finding.confidence) }}</span>
            <span>·</span>
            <span>发现于 {{ fmtTime(finding.created_at) }}</span>
          </span>
        </template>
        <template #actions>
          <el-button :icon="CopyDocument" @click="copySummary">复制漏洞摘要</el-button>
          <el-button type="primary" plain :icon="Document" @click="openReport">所属任务报告</el-button>
        </template>
      </PageHeader>

      <div class="detail-layout">
        <!-- 主列：接口信息、专项分析、证据链、修复建议 -->
        <div class="main-col">
          <!-- 1. 目标接口与参数 -->
          <div class="panel">
            <div class="panel-head">
              <div class="panel-title"><el-icon><Link /></el-icon>受影响接口与输入点</div>
              <el-button link size="small" :icon="CopyDocument" @click="copyUrl">复制 URL</el-button>
            </div>
            <div class="panel-body">
              <div class="url-bar">
                <span class="method-pill" :class="finding.method">{{ finding.method }}</span>
                <span class="mono url-text">{{ finding.url }}</span>
              </div>

              <el-descriptions :column="2" border size="small" class="mt-12">
                <el-descriptions-item label="参数位置">
                  <el-tag size="small" type="info" effect="plain">{{ finding.parameter_location }}</el-tag>
                </el-descriptions-item>
                <el-descriptions-item label="参数名称">
                  <span class="mono param-highlight">{{ finding.parameter_name || '-' }}</span>
                </el-descriptions-item>
                <el-descriptions-item v-if="detail.context" label="检测上下文">
                  <span class="mono">{{ detail.context }}</span>
                  <span v-if="detail.contexts?.length > 1" class="muted small">
                    （共 {{ detail.contexts.length }} 处：{{ detail.contexts.join(', ') }}）
                  </span>
                </el-descriptions-item>
                <el-descriptions-item v-if="detail.detection" label="判定方式">
                  <span class="mono">{{ detail.detection }}</span>
                </el-descriptions-item>
                <el-descriptions-item v-if="detail.csp !== undefined" label="CSP 策略" :span="2">
                  <span class="mono small">{{ detail.csp || '未设置 Content-Security-Policy' }}</span>
                </el-descriptions-item>
                <el-descriptions-item label="复扫指纹" :span="2">
                  <span class="mono muted small">{{ finding.fingerprint }}</span>
                </el-descriptions-item>
              </el-descriptions>

              <el-alert v-if="detail.unsupported_reason" :title="`未升级为确认的原因：${detail.unsupported_reason}`"
                        type="warning" :closable="false" show-icon class="mt-12" />
              <el-alert v-if="detail.note" :title="detail.note" type="info" :closable="false" show-icon class="mt-12" />
            </div>
          </div>

          <!-- 2. 模块专项技术细节 -->
          <div v-if="hasSpecialSection" class="panel">
            <div class="panel-head">
              <div class="panel-title"><el-icon><DataAnalysis /></el-icon>技术判定细节</div>
            </div>
            <div class="panel-body">
              <!-- SQLi 布尔差异组 -->
              <template v-if="detail.pairs?.length">
                <div class="sub-head">SQL 布尔差异采样对照</div>
                <el-table :data="detail.pairs" size="small" border>
                  <el-table-column prop="pair" label="组" width="52" align="center" />
                  <el-table-column label="真条件 Payload" min-width="180">
                    <template #default="{ row }"><span class="mono c-true">{{ row.payload_true || '-' }}</span></template>
                  </el-table-column>
                  <el-table-column label="假条件 Payload" min-width="180">
                    <template #default="{ row }"><span class="mono c-false">{{ row.payload_false || '-' }}</span></template>
                  </el-table-column>
                  <el-table-column prop="sim_base_true" label="sim(基线,真)" width="115" align="center" />
                  <el-table-column prop="sim_base_false" label="sim(基线,假)" width="115" align="center" />
                  <el-table-column prop="sim_true_false" label="sim(真,假)" width="105" align="center" />
                  <el-table-column prop="result" label="结论" width="110" />
                </el-table>
              </template>

              <!-- SQLi 错误特征 -->
              <template v-if="detail.error_leads?.length">
                <div class="sub-head">数据库错误特征命中</div>
                <el-table :data="detail.error_leads" size="small" border>
                  <el-table-column prop="engine" label="数据库引擎" width="120" />
                  <el-table-column label="触发 Payload" min-width="180">
                    <template #default="{ row }"><span class="mono">{{ row.payload }}</span></template>
                  </el-table-column>
                  <el-table-column label="命中报错特征" min-width="220">
                    <template #default="{ row }"><span class="mono c-false">{{ row.signature }}</span></template>
                  </el-table-column>
                </el-table>
              </template>

              <!-- XSS 浏览器执行验证 -->
              <template v-if="detail.executions?.length">
                <div class="sub-head">Playwright 浏览器执行验证</div>
                <el-table :data="detail.executions" size="small" border>
                  <el-table-column label="Payload" min-width="220">
                    <template #default="{ row }"><span class="mono">{{ row.payload }}</span></template>
                  </el-table-column>
                  <el-table-column label="回调执行" width="95" align="center">
                    <template #default="{ row }">
                      <el-tag :type="row.result?.executed ? 'danger' : 'info'" size="small">
                        {{ row.result?.executed ? '已执行' : '未触发' }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="渲染页面" min-width="190" show-overflow-tooltip>
                    <template #default="{ row }"><span class="mono small">{{ row.result?.page_url || '-' }}</span></template>
                  </el-table-column>
                  <el-table-column label="耗时" width="85" align="right">
                    <template #default="{ row }">{{ row.result?.duration_ms ?? '-' }} ms</template>
                  </el-table-column>
                  <el-table-column label="阻断 / 说明" min-width="160">
                    <template #default="{ row }">{{ row.result?.blocked_reason || row.result?.error || '-' }}</template>
                  </el-table-column>
                </el-table>
              </template>

              <!-- DOM XSS Sink 命中 -->
              <template v-if="detail.sinks?.length">
                <div class="sub-head">DOM 危险 Sink 流入记录</div>
                <el-table :data="detail.sinks" size="small" border>
                  <el-table-column prop="sink" label="Sink 点" width="150">
                    <template #default="{ row }"><span class="mono c-false">{{ row.sink }}</span></template>
                  </el-table-column>
                  <el-table-column label="流入值" min-width="260">
                    <template #default="{ row }"><span class="mono small">{{ row.value }}</span></template>
                  </el-table-column>
                </el-table>
              </template>

              <!-- 文件上传 -->
              <template v-if="finding.category === 'upload' && (detail.allowed_extensions || detail.files)">
                <div class="sub-head">文件上传策略核验</div>
                <el-descriptions :column="2" border size="small">
                  <el-descriptions-item label="业务允许后缀">
                    <span class="mono">{{ (detail.allowed_extensions || []).join(', ') || '-' }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item label="被接受的危险后缀">
                    <span class="mono c-false">{{ (detail.accepted_blocked_extensions || []).join(', ') || '-' }}</span>
                  </el-descriptions-item>
                  <el-descriptions-item label="落地可访问性" :span="2">
                    <el-tag :type="detail.retrievable ? 'danger' : 'warning'" size="small">
                      {{ detail.retrievable ? '已落地且可直接访问回读' : '服务端接受上传，未确认直接落地路径' }}
                    </el-tag>
                  </el-descriptions-item>
                </el-descriptions>
              </template>

              <!-- CSRF -->
              <template v-if="finding.category === 'csrf' && detail.probe_field">
                <div class="sub-head">CSRF 跨站状态变更核验</div>
                <el-descriptions :column="2" border size="small">
                  <el-descriptions-item label="探针字段"><span class="mono">{{ detail.probe_field }}</span></el-descriptions-item>
                  <el-descriptions-item label="移除令牌字段"><span class="mono">{{ detail.token_field || '(无令牌字段)' }}</span></el-descriptions-item>
                  <el-descriptions-item label="伪造跨站 Origin"><span class="mono">{{ detail.origin || '-' }}</span></el-descriptions-item>
                  <el-descriptions-item label="Cookie SameSite"><span class="mono">{{ detail.samesite || '自动' }}</span></el-descriptions-item>
                  <el-descriptions-item label="测试值自动恢复" :span="2">
                    <el-tag :type="detail.restored ? 'success' : 'warning'" size="small">
                      {{ detail.restored ? '已自动恢复原值' : '未确认恢复，请人工核查' }}
                    </el-tag>
                  </el-descriptions-item>
                </el-descriptions>
              </template>

              <!-- SSRF -->
              <template v-if="finding.category === 'ssrf' && detail.callback_url">
                <div class="sub-head">SSRF 受控回调命中</div>
                <el-descriptions :column="2" border size="small">
                  <el-descriptions-item label="回调地址" :span="2"><span class="mono">{{ detail.callback_url }}</span></el-descriptions-item>
                  <el-descriptions-item label="来源客户端"><span class="mono">{{ detail.client || '-' }}</span></el-descriptions-item>
                  <el-descriptions-item label="探测 Token"><span class="mono">{{ detail.token || '-' }}</span></el-descriptions-item>
                  <el-descriptions-item label="请求 User-Agent" :span="2"><span class="mono small">{{ detail.user_agent || '-' }}</span></el-descriptions-item>
                </el-descriptions>
              </template>

              <!-- 越权访问 -->
              <template v-if="finding.category === 'authz' && detail.account !== undefined">
                <div class="sub-head">多账号越权响应比对</div>
                <el-descriptions :column="3" border size="small">
                  <el-descriptions-item label="低权限身份"><span class="mono">{{ detail.account }}</span></el-descriptions-item>
                  <el-descriptions-item label="权限等级">{{ detail.level || (detail.anonymous ? '匿名' : '-') }}</el-descriptions-item>
                  <el-descriptions-item label="正文相似度"><b class="c-false">{{ detail.similarity }}</b></el-descriptions-item>
                </el-descriptions>
              </template>
            </div>
          </div>

          <!-- 3. 成对真/假响应左右对照 -->
          <div v-if="evidencePairs.length" class="panel">
            <div class="panel-head">
              <div class="panel-title"><el-icon><ScaleToOriginal /></el-icon>真 / 假条件响应对照</div>
            </div>
            <div class="panel-body">
              <div v-for="pair in evidencePairs" :key="pair.key" class="diff-pair">
                <div class="diff-head mono">{{ pair.key }}</div>
                <div class="diff-cols">
                  <div class="diff-col">
                    <div class="diff-label true">
                      真条件 · <span class="mono">{{ pair.trueEv?.extra?.payload }}</span>
                    </div>
                    <pre class="code">{{ pair.trueEv?.response_snippet || '-' }}</pre>
                  </div>
                  <div class="diff-col">
                    <div class="diff-label false">
                      假条件 · <span class="mono">{{ pair.falseEv?.extra?.payload }}</span>
                    </div>
                    <pre class="code">{{ pair.falseEv?.response_snippet || '-' }}</pre>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <!-- 4. 完整证据链 -->
          <div class="panel">
            <div class="panel-head">
              <div class="panel-title">
                <el-icon><Files /></el-icon>探测证据链
                <span class="muted small">（共 {{ finding.evidence?.length || 0 }} 条，响应片段均以纯文本安全转义展示）</span>
              </div>
              <el-button v-if="finding.evidence?.length" link size="small" type="primary" @click="toggleAllEvidence">
                {{ activeEvNames.length === finding.evidence.length ? '全部收起' : '全部展开' }}
              </el-button>
            </div>
            <div class="panel-body">
              <el-empty v-if="!finding.evidence?.length" description="无关联证据记录" :image-size="60" />
              <el-collapse v-else v-model="activeEvNames">
                <el-collapse-item v-for="(ev, idx) in finding.evidence" :key="ev.id" :name="ev.id">
                  <template #title>
                    <div class="ev-title">
                      <span class="ev-index">#{{ idx + 1 }}</span>
                      <el-tag size="small" :type="kindMeta(ev.kind).type" effect="plain">{{ kindMeta(ev.kind).label }}</el-tag>
                      <span class="ev-label">{{ ev.label }}</span>
                      <span class="mono muted small">{{ ev.probe_id }}</span>
                    </div>
                  </template>
                  <div class="ev-block">
                    <div v-if="ev.diff_summary" class="diff-banner">{{ ev.diff_summary }}</div>
                    <div class="ev-sec">
                      <div class="ev-sec-head">
                        <span>请求摘要（敏感头已脱敏）</span>
                        <el-button link size="small" :icon="CopyDocument" @click="copyObj(ev.request_summary)">复制</el-button>
                      </div>
                      <pre class="code">{{ pretty(ev.request_summary) }}</pre>
                    </div>
                    <div v-if="ev.extra && Object.keys(ev.extra).length" class="ev-sec">
                      <div class="ev-sec-head"><span>附加元数据</span></div>
                      <pre class="code">{{ pretty(ev.extra) }}</pre>
                    </div>
                    <div v-if="ev.response_snippet" class="ev-sec">
                      <div class="ev-sec-head">
                        <span>响应片段</span>
                        <el-button link size="small" :icon="CopyDocument" @click="copyRaw(ev.response_snippet)">复制</el-button>
                      </div>
                      <pre class="code">{{ ev.response_snippet }}</pre>
                    </div>
                  </div>
                </el-collapse-item>
              </el-collapse>
            </div>
          </div>

          <!-- 5. 修复建议 -->
          <div class="panel remediation-panel">
            <div class="panel-head">
              <div class="panel-title"><el-icon><FirstAidKit /></el-icon>修复与加固建议</div>
            </div>
            <div class="panel-body">
              <p class="remediation">{{ finding.remediation || '请结合业务上下文对输入做严格校验、参数化处理或最小权限控制。' }}</p>
            </div>
          </div>
        </div>

        <!-- 右侧固定栏：人工复核 -->
        <aside class="side-col">
          <div class="panel">
            <div class="panel-head">
              <div class="panel-title"><el-icon><Checked /></el-icon>人工复核</div>
              <el-tag size="small" :type="reviewStatusMeta.type">{{ reviewStatusMeta.label }}</el-tag>
            </div>
            <div class="panel-body">
              <div class="review-options">
                <div v-for="opt in reviewOptions" :key="opt.value" class="rv-card"
                     :class="{ on: reviewVal === opt.value, [`c-${opt.value}`]: reviewVal === opt.value }"
                     @click="changeReview(opt.value)">
                  <div class="rv-title">{{ opt.title }}</div>
                  <div class="muted small">{{ opt.desc }}</div>
                </div>
              </div>

              <div class="section-label">复核备注</div>
              <el-input v-model="reviewNote" type="textarea" :rows="5"
                        placeholder="记录手工复现步骤、实际业务影响评估，或判定为误报的原因..." />
              <el-button type="primary" class="save-btn" :loading="saving" @click="saveNote">
                保存复核备注
              </el-button>
            </div>
          </div>
        </aside>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  CopyDocument, Document, Link, DataAnalysis, ScaleToOriginal, Files, FirstAidKit, Checked,
} from '@element-plus/icons-vue'
import api from '../api'
import PageHeader from '../components/PageHeader.vue'
import SeverityTag from '../components/SeverityTag.vue'
import {
  confidenceLabel, copyText, errMsg, findingStatus, fmtTime, moduleLabel, reviewStatus, severity,
} from '../utils/format'

const route = useRoute()
const loading = ref(false)
const saving = ref(false)
const finding = ref(null)
const reviewVal = ref('open')
const reviewNote = ref('')
const activeEvNames = ref([])

const reviewOptions = [
  { value: 'open', title: '待复核', desc: '尚未人工确认' },
  { value: 'accepted', title: '确认接受', desc: '真实有效漏洞，纳入整改' },
  { value: 'rejected', title: '误报排除', desc: '不可利用或非安全问题' },
]

const detail = computed(() => finding.value?.detail || {})
const reviewStatusMeta = computed(() => reviewStatus(reviewVal.value))

const hasSpecialSection = computed(() => {
  const d = detail.value
  const cat = finding.value?.category
  return Boolean(
    d.pairs?.length || d.error_leads?.length || d.executions?.length || d.sinks?.length ||
    (cat === 'upload' && (d.allowed_extensions || d.files)) ||
    (cat === 'csrf' && d.probe_field) ||
    (cat === 'ssrf' && d.callback_url) ||
    (cat === 'authz' && d.account !== undefined),
  )
})

const evidencePairs = computed(() => {
  const evs = finding.value?.evidence || []
  const groups = new Map()
  for (const ev of evs) {
    const m = /^(.*)-(t|f)$/.exec(ev.probe_id || '')
    if (!m) continue
    const key = m[1]
    if (!groups.has(key)) groups.set(key, { key, trueEv: null, falseEv: null })
    if (m[2] === 't') groups.get(key).trueEv = ev
    else groups.get(key).falseEv = ev
  }
  return [...groups.values()].filter((g) => g.trueEv && g.falseEv)
})

function kindMeta(kind) {
  return {
    http: { label: 'HTTP', type: 'info' },
    browser: { label: '浏览器', type: 'warning' },
    callback: { label: '回调', type: 'danger' },
  }[kind] || { label: kind || '证据', type: 'info' }
}

function pretty(obj) {
  try { return JSON.stringify(obj, null, 2) } catch (e) { return String(obj) }
}

function toggleAllEvidence() {
  const all = (finding.value?.evidence || []).map((e) => e.id)
  activeEvNames.value = activeEvNames.value.length === all.length ? [] : all
}

async function copyUrl() {
  if (await copyText(finding.value.url)) ElMessage.success('已复制 URL')
}
async function copyRaw(text) {
  if (await copyText(text)) ElMessage.success('已复制')
}
async function copyObj(obj) {
  if (await copyText(pretty(obj))) ElMessage.success('已复制请求摘要')
}
async function copySummary() {
  const f = finding.value
  const text = [
    `【${severity(f.severity).label}】${f.title}`,
    `- 规则 ID: ${f.rule_id} (${findingStatus(f.status).label}, 置信度: ${confidenceLabel(f.confidence)})`,
    `- 接口: ${f.method} ${f.url}`,
    `- 参数: ${f.parameter_location}:${f.parameter_name}`,
    `- 指纹: ${f.fingerprint}`,
    f.remediation ? `- 修复建议: ${f.remediation}` : '',
  ].filter(Boolean).join('\n')
  if (await copyText(text)) ElMessage.success('已复制漏洞摘要（Markdown）')
}

function openReport() { window.open(api.reportUrl(finding.value.task_id), '_blank') }

async function load() {
  loading.value = true
  try {
    finding.value = await api.getFinding(route.params.id)
    reviewVal.value = finding.value.review_status
    reviewNote.value = finding.value.review_note || ''
    // 默认展开第一条证据，免去多点一次
    activeEvNames.value = finding.value.evidence?.length ? [finding.value.evidence[0].id] : []
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    loading.value = false
  }
}

async function changeReview(val) {
  reviewVal.value = val
  try {
    await api.reviewFinding(finding.value.id, val, reviewNote.value)
    finding.value.review_status = val
    ElMessage.success('复核状态已更新')
  } catch (e) {
    ElMessage.error(errMsg(e))
  }
}

async function saveNote() {
  saving.value = true
  try {
    await api.reviewFinding(finding.value.id, reviewVal.value, reviewNote.value)
    ElMessage.success('复核备注已保存')
  } catch (e) {
    ElMessage.error(errMsg(e))
  } finally {
    saving.value = false
  }
}

watch(() => route.params.id, load)
onMounted(load)
</script>

<style scoped>
.meta-line { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.detail-layout { display: grid; grid-template-columns: minmax(0, 1fr) 310px; gap: 16px; align-items: start; }
@media (max-width: 1080px) { .detail-layout { grid-template-columns: 1fr; } }
.side-col { position: sticky; top: 76px; }

.url-bar {
  display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 8px;
  background: var(--vs-surface-2); border: 1px solid var(--vs-border); word-break: break-all;
}
.method-pill {
  flex: 0 0 auto; padding: 2px 8px; border-radius: 5px; font-family: var(--vs-font-mono);
  font-size: 12px; font-weight: 700; background: var(--el-color-success-light-9); color: var(--vs-ok);
}
.method-pill.POST { background: var(--el-color-warning-light-9); color: var(--el-color-warning); }
.method-pill.PUT, .method-pill.PATCH { background: var(--el-color-primary-light-9); color: var(--vs-accent); }
.method-pill.DELETE { background: var(--el-color-danger-light-9); color: var(--vs-danger); }
.url-text { font-size: 13px; }
.param-highlight { color: var(--vs-accent); font-weight: 600; }
.mt-12 { margin-top: 12px; }

.sub-head { font-weight: 600; font-size: 13.5px; margin: 14px 0 8px; color: var(--vs-text); }
.sub-head:first-child { margin-top: 0; }
.c-true { color: var(--vs-ok); }
.c-false { color: var(--vs-danger); }

.diff-pair + .diff-pair { margin-top: 16px; }
.diff-head { font-size: 12px; color: var(--vs-muted); margin-bottom: 6px; }
.diff-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
@media (max-width: 820px) { .diff-cols { grid-template-columns: 1fr; } }
.diff-col { min-width: 0; }
.diff-label { font-size: 12.5px; font-weight: 600; margin-bottom: 4px; }
.diff-label.true { color: var(--vs-ok); }
.diff-label.false { color: var(--vs-danger); }

.ev-title { display: flex; align-items: center; gap: 8px; min-width: 0; flex-wrap: wrap; }
.ev-index { font-family: var(--vs-font-mono); font-size: 12px; color: var(--vs-muted); }
.ev-label { font-weight: 500; color: var(--vs-text); }
.ev-block { padding: 4px 2px; }
.diff-banner {
  padding: 8px 12px; border-radius: 6px; font-size: 12.5px; margin-bottom: 10px;
  background: var(--vs-accent-soft); color: var(--vs-text); border-left: 3px solid var(--vs-accent);
}
.ev-sec + .ev-sec { margin-top: 10px; }
.ev-sec-head { display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--vs-muted); }

.remediation-panel { border-left: 3px solid var(--vs-ok); }
.remediation { margin: 0; color: var(--vs-text); line-height: 1.75; white-space: pre-line; }

.review-options { display: flex; flex-direction: column; gap: 8px; }
.rv-card {
  padding: 10px 12px; border-radius: 8px; border: 1.5px solid var(--vs-border); cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
}
.rv-card:hover { border-color: var(--vs-border-strong); }
.rv-card.on { border-color: var(--vs-accent); background: var(--vs-accent-soft); }
.rv-card.c-accepted { border-color: var(--vs-ok); background: var(--el-color-success-light-9); }
.rv-card.c-rejected { border-color: var(--vs-danger); background: var(--el-color-danger-light-9); }
.rv-title { font-weight: 600; font-size: 13.5px; margin-bottom: 2px; }
.save-btn { width: 100%; margin-top: 10px; }
</style>
