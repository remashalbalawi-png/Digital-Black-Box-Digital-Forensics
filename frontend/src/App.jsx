import { Navigate, Route, Routes } from 'react-router-dom'
import AppShell from './components/AppShell'
import ProtectedRoute from './components/ProtectedRoute'
import { useAuth } from './context/AuthContext'
import AuditPage from './pages/AuditPage'
import CollectorsPage from './pages/CollectorsPage'
import CasesPage from './pages/CasesPage'
import DashboardPage from './pages/DashboardPage'
import DetectionsPage from './pages/DetectionsPage'
import EventsPage from './pages/EventsPage'
import ForbiddenPage from './pages/ForbiddenPage'
import IntegrityPage from './pages/IntegrityPage'
import LoginPage from './pages/LoginPage'
import RegisterPage from './pages/RegisterPage'
import RolesPage from './pages/RolesPage'
import UsersPage from './pages/UsersPage'

function PermissionRoute({permission,children}){const {hasPermission}=useAuth(); return hasPermission(permission)?children:<ForbiddenPage/>}

export default function App(){return <Routes>
  <Route path="/login" element={<LoginPage/>}/>
  <Route path="/register" element={<RegisterPage/>}/>
  <Route element={<ProtectedRoute><AppShell/></ProtectedRoute>}>
    <Route index element={<DashboardPage/>}/>
    <Route path="users" element={<PermissionRoute permission="users.manage"><UsersPage/></PermissionRoute>}/>
    <Route path="roles" element={<RolesPage/>}/>
    <Route path="audit" element={<PermissionRoute permission="audit.view"><AuditPage/></PermissionRoute>}/>
    <Route path="collectors" element={<PermissionRoute permission="collectors.view"><CollectorsPage/></PermissionRoute>}/>
    <Route path="events" element={<PermissionRoute permission="events.view"><EventsPage/></PermissionRoute>}/>
    <Route path="detections" element={<PermissionRoute permission="detections.view"><DetectionsPage/></PermissionRoute>}/>
    <Route path="integrity" element={<IntegrityPage/>}/>
    <Route path="cases" element={<PermissionRoute permission="cases.view"><CasesPage/></PermissionRoute>}/>
  </Route>
  <Route path="*" element={<Navigate to="/" replace/>}/>
</Routes>}
