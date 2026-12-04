// 统一的标签、颜色与格式化工具：各页面共享，避免各写一份映射表

export const TASK_STATUS = {
  queued: { label: '排队中', type: 'info' },
  running: { label: '执行中', type: 'primary' },
  cancel_requested: { label: '取消中', type: 'warning' },
  cancelled: { label: '已取消', type: 'warning' },
  completed: { label: '已完成', type: 'success' },
  failed: { label: '失败', type: 'danger' },
  interrupted: { label: '中断', type: 'danger' },
}
export const ACTIVE_STATUSES = ['queued', 'running', 'cancel_requested']

export const MODULE_STATUS = {
  pending: { label: '等待', type: 'info' },
  running: { label: '执行中', type: 'primary' },
  completed: { label: '完成', type: 'success' },
  partial: { label: '部分完成', type: 'warning' },
  failed: { label: '失败', type: 'danger' },
  unsupported: { label: '不适用', type: 'info' },
  cancelled: { label: '已取消', type: 'warning' },
}

export const SEVERITY = {
  critical: { label: '严重', type: 'danger', color: 'var(--vs-sev-critical)', rank: 5 },
  high: { label: '高危', type: 'danger', color: 'var(--vs-sev-high)', rank: 4 },
  medium: { label: '中危', type: 'warning', color: 'var(--vs-sev-medium)', rank: 3 },
  low: { label: '低危', type: 'primary', color: 'var(--vs-sev-low)', rank: 2 },
  info: { label: '信息', type: 'info', color: 'var(--vs-sev-info)', rank: 1 },
}
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

export const CONFIDENCE = { high: '高', medium: '中', low: '低', certain: '确定', firm: '较高', tentative: '待定' }

export const FINDING_STATUS = {
  confirmed: { label: '已确认', type: 'danger' },
  lead: { label: '疑似线索', type: 'warning' },
  unsupported: { label: '无法可靠判断', type: 'info' },
}

export const REVIEW_STATUS = {
  open: { label: '待复核', type: 'info' },
  accepted: { label: '已接受', type: 'success' },
  rejected: { label: '误报', type: 'danger' },
}

export const MODULES = {
  sqli: { label: 'SQL 注入', short: 'SQLi', desc: '错误线索 + 多上下文布尔差异，可选时间盲注' },
  xss: { label: '跨站脚本', short: 'XSS', desc: '反射 / 存储 / DOM，多上下文 + 浏览器执行确认' },
  upload: { label: '文件上传', short: 'Upload', desc: '按业务允许类型校验，核实落地可访问并自动清理' },
  csrf: { label: '跨站请求伪造', short: 'CSRF', desc: '去令牌 + 跨站来源提交，验证状态真实改变后恢复' },
  ssrf: { label: '服务端请求伪造', short: 'SSRF', desc: '受控回调 + 探测编号关联，支持外部反连平台' },
  authz: { label: '越权访问', short: 'Authz', desc: '多账号只读端点比对，发现低权限越权读取' },
}

export function meta(map, key, fallbackType = 'info') {
  return map[key] || { label: key || '-', type: fallbackType }
}
export const taskStatus = (s) => meta(TASK_STATUS, s)
export const moduleStatus = (s) => meta(MODULE_STATUS, s)
export const severity = (s) => meta(SEVERITY, s)
export const findingStatus = (s) => meta(FINDING_STATUS, s)
export const reviewStatus = (s) => meta(REVIEW_STATUS, s)
export const moduleLabel = (m) => MODULES[m]?.label || m
export const moduleShort = (m) => MODULES[m]?.short || m
export const confidenceLabel = (c) => CONFIDENCE[c] || c || '-'

// 后端返回无时区的 UTC 时间
function toDate(value) {
  if (!value) return null
  const s = String(value)
  return new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : s + 'Z')
}

export function fmtTime(value) {
  const d = toDate(value)
  if (!d || isNaN(d)) return '-'
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function fromNow(value) {
  const d = toDate(value)
  if (!d || isNaN(d)) return '-'
  const diff = (Date.now() - d.getTime()) / 1000
  if (diff < 60) return '刚刚'
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`
  if (diff < 86400 * 30) return `${Math.floor(diff / 86400)} 天前`
  return fmtTime(value).slice(0, 10)
}

export function duration(start, end) {
  const a = toDate(start)
  if (!a) return '-'
  const b = toDate(end) || new Date()
  let sec = Math.max(0, Math.round((b - a) / 1000))
  const h = Math.floor(sec / 3600)
  sec -= h * 3600
  const m = Math.floor(sec / 60)
  const s = sec - m * 60
  if (h) return `${h} 时 ${m} 分`
  if (m) return `${m} 分 ${s} 秒`
  return `${s} 秒`
}

export function percent(task) {
  if (!task) return 0
  if (!task.input_point_total) return task.status === 'completed' ? 100 : 0
  return Math.min(100, Math.round((task.input_point_done / task.input_point_total) * 100))
}

// FastAPI 错误：detail 可能是字符串，也可能是校验错误数组
export function errMsg(e) {
  const detail = e?.response?.data?.detail
  if (Array.isArray(detail)) {
    return detail.map((d) => `${(d.loc || []).slice(1).join('.')}: ${d.msg}`).join('；')
  }
  if (detail) return String(detail)
  if (e?.response?.status === 401) return '未授权：请在右上角设置 API 令牌'
  if (e?.code === 'ERR_NETWORK') return '无法连接后端 API，请确认服务已启动'
  return e?.message || String(e)
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch (e) {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  }
}

export function splitList(text, sep = ',') {
  return (text || '').split(sep).map((s) => s.trim()).filter(Boolean)
}
