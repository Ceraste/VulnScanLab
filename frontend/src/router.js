import { createRouter, createWebHistory } from 'vue-router'

const router = createRouter({
  history: createWebHistory('/app/'),
  routes: [
    { path: '/', redirect: '/dashboard' },
    {
      path: '/dashboard', name: 'dashboard',
      component: () => import('./views/DashboardView.vue'),
      meta: { title: '概览', section: 'dashboard' },
    },
    {
      path: '/scan/new', name: 'scan-new',
      component: () => import('./views/ScanCreateView.vue'),
      meta: { title: '新建扫描', section: 'scan' },
    },
    {
      path: '/tasks', name: 'tasks',
      component: () => import('./views/TasksView.vue'),
      meta: { title: '扫描任务', section: 'tasks' },
    },
    {
      path: '/tasks/:id', name: 'task-detail',
      component: () => import('./views/TaskDetailView.vue'), props: true,
      meta: { title: '任务详情', section: 'tasks', parent: { title: '扫描任务', path: '/tasks' } },
    },
    {
      path: '/findings/:id', name: 'finding-detail',
      component: () => import('./views/FindingDetailView.vue'), props: true,
      meta: { title: '漏洞详情', section: 'tasks', parent: { title: '扫描任务', path: '/tasks' } },
    },
    {
      path: '/targets', name: 'targets',
      component: () => import('./views/TargetsView.vue'),
      meta: { title: '目标管理', section: 'targets' },
    },
    { path: '/:pathMatch(.*)*', redirect: '/dashboard' },
  ],
  scrollBehavior: () => ({ top: 0 }),
})

router.afterEach((to) => {
  document.title = `${to.meta.title ? to.meta.title + ' · ' : ''}VulnScanLab`
})

export default router
