<template>
  <div v-if="finding">
    <el-card shadow="never" class="card">
      <template #header>
        <div class="head">
          <span class="title">{{ finding.title }}</span>
          <div>
            <el-tag :type="sevType(finding.severity)" size="small">风险 {{ finding.severity }}</el-tag>
            <el-tag size="small" type="info">置信度 {{ finding.confidence }}</el-tag>
            <el-tag size="small" :type="finding.status === 'confirmed' ? 'danger' : 'warning'">
              {{ finding.status }}
            </el-tag>
          </div>
        </div>
      </template>

      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="规则 ID">
          <span class="mono">{{ finding.rule_id }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="类别">{{ finding.category }}</el-descriptions-item>
        <el-descriptions-item label="接口" :span="2">
          <span class="mono">{{ finding.method }} {{ finding.url }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="参数位置">{{ finding.parameter_location }}</el-descriptions-item>
        <el-descriptions-item label="参数名"><span class="mono">{{ finding.parameter_name }}</span></el-descriptions-item>
        <el-descriptions-item label="复扫标识" :span="2">
          <span class="mono small">{{ finding.fingerprint }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="上下文" v-if="finding.detail.context">{{ finding.detail.context }}</el-descriptions-item>
        <el-descriptions-item label="CSP" v-if="finding.detail.csp">
          <span class="mono">{{ finding.detail.csp || '无' }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="未确认原因" :span="2" v-if="finding.detail.unsupported_reason">
          {{ finding.detail.unsupported_reason }}
        </el-descriptions-item>
      </el-descriptions>

      <el-divider content-position="left">复核</el-divider>
      <el-radio-group v-model="reviewStatus" @change="saveReview">
        <el-radio-button value="open">待复核</el-radio-button>
        <el-radio-button value="accepted">确认接受</el-radio-button>
        <el-radio-button value="rejected">误报排除</el-radio-button>
      </el-radio-group>
      <div class="review-note">
        <el-input v-model="reviewNote" type="textarea" :rows="2"
                  placeholder="复核备注，例如复现步骤、影响判断、误报原因" />
        <el-button size="small" type="primary" class="note-btn" @click="saveNote">保存备注</el-button>
      </div>

      <template v-if="finding.detail.pairs?.length">
        <el-divider content-position="left">布尔差异对照</el-divider>
        <el-table :data="finding.detail.pairs" size="small">
          <el-table-column prop="pair" label="组" width="50" />
          <el-table-column label="真条件" min-width="180">
            <template #default="{ row }"><span class="mono">{{ row.payload_true || '-' }}</span></template>
          </el-table-column>
          <el-table-column label="假条件" min-width="180">
            <template #default="{ row }"><span class="mono">{{ row.payload_false || '-' }}</span></template>
          </el-table-column>
          <el-table-column prop="sim_base_true" label="sim(base,true)" width="130" />
          <el-table-column prop="sim_base_false" label="sim(base,false)" width="130" />
          <el-table-column prop="sim_true_false" label="sim(true,false)" width="130" />
          <el-table-column prop="result" label="结论" width="120" />
        </el-table>
      </template>

      <template v-if="finding.detail.executions?.length">
        <el-divider content-position="left">浏览器验证</el-divider>
        <el-table :data="finding.detail.executions" size="small">
          <el-table-column label="payload" min-width="200">
            <template #default="{ row }"><span class="mono">{{ row.payload }}</span></template>
          </el-table-column>
          <el-table-column label="执行" width="70">
            <template #default="{ row }">
              <el-tag :type="row.result.executed ? 'danger' : 'info'" size="small">
                {{ row.result.executed ? '已执行' : '未执行' }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="页面" min-width="200">
            <template #default="{ row }"><span class="mono small">{{ row.result.page_url }}</span></template>
          </el-table-column>
          <el-table-column prop="result.duration_ms" label="耗时(ms)" width="100" />
          <el-table-column label="原因" min-width="180">
            <template #default="{ row }">{{ row.result.blocked_reason || row.result.error || '-' }}</template>
          </el-table-column>
        </el-table>
      </template>

      <template v-if="finding.detail.error_leads?.length">
        <el-divider content-position="left">错误线索</el-divider>
        <el-table :data="finding.detail.error_leads" size="small">
          <el-table-column prop="engine" label="引擎" width="110" />
          <el-table-column label="payload" min-width="200">
            <template #default="{ row }"><span class="mono">{{ row.payload }}</span></template>
          </el-table-column>
          <el-table-column label="特征" min-width="220">
            <template #default="{ row }"><span class="mono">{{ row.signature }}</span></template>
          </el-table-column>
        </el-table>
      </template>

      <template v-if="evidencePairs.length">
        <el-divider content-position="left">真/假响应对照</el-divider>
        <div v-for="pair in evidencePairs" :key="pair.key" class="diff-pair">
          <div class="diff-head mono">{{ pair.key }}</div>
          <div class="diff-cols">
            <div class="diff-col">
              <div class="diff-label true">真条件 <span class="mono">{{ pair.trueEv?.extra?.payload }}</span></div>
              <pre class="code">{{ pair.trueEv?.response_snippet || '-' }}</pre>
            </div>
            <div class="diff-col">
              <div class="diff-label false">假条件 <span class="mono">{{ pair.falseEv?.extra?.payload }}</span></div>
              <pre class="code">{{ pair.falseEv?.response_snippet || '-' }}</pre>
            </div>
          </div>
        </div>
      </template>

      <el-divider content-position="left">证据（{{ finding.evidence.length }} 条）</el-divider>
      <el-collapse>
        <el-collapse-item v-for="ev in finding.evidence" :key="ev.id" :name="ev.id">
          <template #title>
            <span class="mono small">{{ ev.probe_id }}</span>
            <el-tag size="small" type="info" class="ml">{{ ev.kind }}</el-tag>
            <span class="ml ev-label">{{ ev.label }}</span>
          </template>
          <div class="ev-block">
            <div class="ev-k">请求摘要</div>
            <pre class="code">{{ pretty(ev.request_summary) }}</pre>
            <template v-if="ev.diff_summary">
              <div class="ev-k">差异摘要</div>
              <pre class="code">{{ ev.diff_summary }}</pre>
            </template>
            <template v-if="Object.keys(ev.extra || {}).length">
              <div class="ev-k">附加信息</div>
              <pre class="code">{{ pretty(ev.extra) }}</pre>
            </template>
            <div class="ev-k">响应片段（转义文本展示）</div>
            <pre class="code">{{ ev.response_snippet }}</pre>
          </div>
        </el-collapse-item>
      </el-collapse>

      <el-divider content-position="left">修复建议</el-divider>
      <p class="remediation">{{ finding.remediation }}</p>
    </el-card>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { useRoute } from 'vue-router'
import api from '../api'

const route = useRoute()
const finding = ref(null)
const reviewStatus = ref('open')
const reviewNote = ref('')

// 把 probe_id 里成对的 -t / -f 证据配成左右对照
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

function sevType(s) {
  return { critical: 'danger', high: 'danger', medium: 'warning', low: 'success', info: 'info' }[s] || 'info'
}
function pretty(obj) {
  try {
    return JSON.stringify(obj, null, 2)
  } catch (e) {
    return String(obj)
  }
}

async function load() {
  try {
    finding.value = await api.getFinding(route.params.id)
    reviewStatus.value = finding.value.review_status
    reviewNote.value = finding.value.review_note || ''
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

async function saveNote() {
  try {
    await api.reviewFinding(finding.value.id, reviewStatus.value, reviewNote.value)
    ElMessage.success('备注已保存')
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

async function saveReview(value) {
  try {
    await api.reviewFinding(finding.value.id, value, reviewNote.value)
    ElMessage.success('复核状态已更新')
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || e.message)
  }
}

onMounted(load)
</script>

<style scoped>
.card { margin-bottom: 16px; }
.head { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.title { font-size: 16px; font-weight: 600; }
.mono { font-family: Consolas, monospace; }
.small { font-size: 12px; }
.ml { margin-left: 8px; }
.ev-label { font-size: 12px; color: #606266; }
.ev-block { padding: 4px 0; }
.ev-k { font-size: 12px; color: #909399; margin-top: 8px; }
.code { background: #f6f8fa; border: 1px solid #eaecf0; border-radius: 6px; padding: 8px 10px;
        font-family: Consolas, monospace; font-size: 12px; white-space: pre-wrap;
        word-break: break-word; max-height: 320px; overflow: auto; margin: 4px 0; }
.remediation { color: #303133; line-height: 1.7; }
.review-note { margin-top: 10px; display: flex; gap: 8px; align-items: flex-start; }
.note-btn { flex: 0 0 auto; }
.diff-pair { margin-bottom: 14px; }
.diff-head { font-size: 12px; color: #909399; margin-bottom: 4px; }
.diff-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.diff-col { min-width: 0; }
.diff-label { font-size: 12px; margin-bottom: 4px; }
.diff-label.true { color: #2f9e5f; }
.diff-label.false { color: #d34b3f; }
</style>