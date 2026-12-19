import { Navigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'
import BrandMark from './BrandMark'
import LanguageSwitch from './LanguageSwitch'
import { ShieldCheck, LogOut } from 'lucide-react'

export default function ProtectedRoute({ children }) {
  const { user, loading, logout } = useAuth()
  const { t } = useLanguage()
  const ar = /[\u0600-\u06ff]/.test(t('login.title'))
  if (loading) return <div className="screen-center"><div className="loader" /></div>
  if (!user) return <Navigate to="/login" replace />
  if (user.role?.code === 'SELF_REGISTERED' && !user.permissions?.includes('dashboard.view')) return (
    <div className="login-page dbb-register-page" dir={ar?'rtl':'ltr'}>
      <div className="login-aurora" aria-hidden="true"/>
      <div className="login-language"><LanguageSwitch/></div>
      <section className="login-story"><BrandMark/><div className="login-story__copy">
        <h1>{ar?'حسابك جاهز':'Your account is ready'}</h1>
        <p>{ar?'تم تفعيل حسابك تلقائيًا.':'Your account was activated automatically.'}</p>
      </div></section>
      <section className="login-panel-wrap"><div className="login-panel dbb-register-panel">
        <div className="login-panel__icon"><ShieldCheck size={22}/></div>
        <span className="eyebrow">{ar?'حساب نشط':'Active account'}</span>
        <h2>{ar?'مرحبًا':'Welcome'}, {user.full_name || user.username}</h2>
        <p>{ar?'تم تسجيل الدخول، لكن دور مشغّل النظام غير متاح حاليًا.':'You are signed in. The demo operator role is currently unavailable.'}</p>
        <button type="button" className="primary-button primary-button--auth" onClick={() => logout()}>{ar?'تسجيل الخروج':'Sign out'}<LogOut size={18}/></button>
      </div></section>
    </div>
  )
  return children
}
