import { Activity, FileSearch, LayoutDashboard, LogOut, Menu, RadioTower, ScrollText, ShieldAlert, ShieldCheck, UserCog, Users, X } from 'lucide-react'
import { NavLink, Outlet } from 'react-router-dom'
import { useState } from 'react'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'
import BrandMark from './BrandMark'
import LanguageSwitch from './LanguageSwitch'

export default function AppShell() {
  const { user, logout, hasPermission } = useAuth()
  const { t, roleName } = useLanguage()
  const [open, setOpen] = useState(false)

  const nav = [
    { to: '/', label: t('nav.overview'), icon: LayoutDashboard, permission: 'dashboard.view' },
    { to: '/collectors', label: t('nav.collectors'), icon: RadioTower, permission: 'collectors.view' },
    { to: '/events', label: t('nav.events'), icon: Activity, permission: 'events.view' },
    { to: '/detections', label: t('nav.detections'), icon: ShieldAlert, permission: 'detections.view' },
    { to: '/integrity', label: t('nav.integrity'), icon: ShieldCheck },
    { to: '/cases', label: t('nav.investigations'), icon: FileSearch, permission: 'cases.view' },
    { to: '/users', label: t('nav.users'), icon: Users, permission: 'users.manage' },
    { to: '/roles', label: t('nav.roles'), icon: UserCog },
    { to: '/audit', label: t('nav.audit'), icon: ScrollText, permission: 'audit.view' },
  ]
  const upcoming = []
  const visible = nav.filter(item => !item.permission || hasPermission(item.permission))
  const initial = user?.full_name?.trim()?.slice(0, 1)?.toUpperCase() || 'U'

  return <div className="app-shell command-shell">
    <aside className={`sidebar command-sidebar ${open ? 'sidebar--open' : ''}`}>
      <div className="sidebar__head command-sidebar__head">
        <BrandMark/>
        <button className="icon-button sidebar__close" onClick={() => setOpen(false)} aria-label={t('common.cancel')}><X size={18}/></button>
      </div>

      <nav className="sidebar__nav command-nav">
        {visible.map(({to, label, icon: Icon}) => <NavLink
          key={to}
          to={to}
          end={to === '/'}
          onClick={() => setOpen(false)}
          className={({isActive}) => `nav-item ${isActive ? 'nav-item--active' : ''}`}
        ><Icon size={17}/><span>{label}</span></NavLink>)}
      </nav>

      <div className="future-list command-future-list">{upcoming.map(({label, icon: Icon}) => <div key={label} className="future-item"><Icon size={16}/><span>{label}</span><span className="future-dot"/></div>)}</div>

      <div className="sidebar__footer command-sidebar__footer">
        <div className="command-user-card">
          <div className="avatar command-user-card__avatar">{initial}</div>
          <div className="command-user-card__identity">
            <strong>{user?.full_name}</strong>
            <small>{roleName(user?.role?.code, user?.role?.name)}</small>
          </div>
          <button className="command-user-card__logout" title={t('shell.signOut')} onClick={() => logout()}><LogOut size={16}/></button>
        </div>
      </div>
    </aside>

    {open && <button className="backdrop" onClick={() => setOpen(false)} aria-label="Close menu"/>}

    <main className="main command-main">
      <header className="topbar command-topbar">
        <div className="topbar__left">
          <button className="icon-button mobile-menu" onClick={() => setOpen(true)}><Menu size={20}/></button>
        </div>
        <div className="topbar__right command-topbar__right">
          <div className="command-system-chip"><span className="command-live-dot"/><span>{t('shell.systemOnline')}</span></div>
          <LanguageSwitch compact/>
        </div>
      </header>
      <div className="page-wrap command-page-wrap"><Outlet/></div>
    </main>
  </div>
}
