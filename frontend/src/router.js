import { createRouter, createWebHistory } from 'vue-router'
import TargetsView from './views/TargetsView.vue'
import TasksView from './views/TasksView.vue'
import TaskDetailView from './views/TaskDetailView.vue'
import FindingDetailView from './views/FindingDetailView.vue'

const router = createRouter({
  history: createWebHistory('/app/'),
  routes: [
    { path: '/', redirect: '/tasks' },
    { path: '/targets', name: 'targets', component: TargetsView },
    { path: '/tasks', name: 'tasks', component: TasksView },
    { path: '/tasks/:id', name: 'task-detail', component: TaskDetailView, props: true },
    { path: '/findings/:id', name: 'finding-detail', component: FindingDetailView, props: true },
  ],
})

export default router