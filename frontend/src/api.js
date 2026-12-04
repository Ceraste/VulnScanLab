import axios from 'axios'

const TOKEN_KEY = 'vulnscan_api_token'

const api = axios.create({
  baseURL: '/api',
  timeout: 60000,
})

// 可选访问令牌：后端设置 VULNSCAN_API_TOKEN 后，前端从 localStorage 读取并附带
api.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY)
  if (token) config.headers['X-API-Token'] = token
  return config
})

export function setApiToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token)
  else localStorage.removeItem(TOKEN_KEY)
}

export function getApiToken() {
  return localStorage.getItem(TOKEN_KEY) || ''
}

export default {
  // targets
  listTargets: () => api.get('/targets').then((r) => r.data),
  getTarget: (id) => api.get(`/targets/${id}`).then((r) => r.data),
  createTarget: (payload) => api.post('/targets', payload).then((r) => r.data),
  deleteTarget: (id) => api.delete(`/targets/${id}`),
  authTest: (targetId, payload) =>
    api.post(`/targets/${targetId}/auth-test`, payload).then((r) => r.data),

  // tasks
  listTasks: () => api.get('/tasks').then((r) => r.data),
  createTask: (payload) => api.post('/tasks', payload).then((r) => r.data),
  getTask: (id) => api.get(`/tasks/${id}`).then((r) => r.data),
  cancelTask: (id) => api.post(`/tasks/${id}/cancel`).then((r) => r.data),
  deleteTask: (id) => api.delete(`/tasks/${id}`),
  compareTasks: (baseId, otherId) =>
    api.get(`/tasks/${baseId}/compare`, { params: { with: otherId } }).then((r) => r.data),

  // findings
  listFindings: (taskId, params) =>
    api.get(`/tasks/${taskId}/findings`, { params }).then((r) => r.data),
  getFinding: (id) => api.get(`/findings/${id}`).then((r) => r.data),
  reviewFinding: (id, reviewStatus, reviewNote) =>
    api.patch(`/findings/${id}/review`, {
      review_status: reviewStatus,
      ...(reviewNote === undefined ? {} : { review_note: reviewNote }),
    }).then((r) => r.data),
  batchReview: (ids, reviewStatus, reviewNote) =>
    api.post('/findings/batch-review', {
      ids,
      review_status: reviewStatus,
      ...(reviewNote === undefined ? {} : { review_note: reviewNote }),
    }).then((r) => r.data),

  // importers：OpenAPI / HAR → 请求模板
  importOpenapi: (doc, baseUrl = '') =>
    api.post('/import/openapi', doc, { params: { base_url: baseUrl } }).then((r) => r.data),
  importHar: (har, baseUrl = '') =>
    api.post('/import/har', har, { params: { base_url: baseUrl } }).then((r) => r.data),

  // misc
  listPlugins: () => api.get('/plugins').then((r) => r.data),
  defaults: () => api.get('/config/defaults').then((r) => r.data),
  health: () => api.get('/health').then((r) => r.data),

  reportUrl: (taskId) => `/api/tasks/${taskId}/report`,
}
