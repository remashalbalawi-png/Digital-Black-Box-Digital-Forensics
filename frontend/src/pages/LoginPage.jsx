import { ArrowRight, Fingerprint, LockKeyhole, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import BrandMark from '../components/BrandMark'
import FieldError from '../components/FieldError'
import LanguageSwitch from '../components/LanguageSwitch'
import PasswordField from '../components/PasswordField'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'
import { parseApiError } from '../lib/apiError'

export default function LoginPage() {
  const { user, login } = useAuth()
  const { t } = useLanguage()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState({})
  const [serverError, setServerError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const message = sessionStorage.getItem('dbb_login_notice')
    if (message) {
      setNotice(message)
      sessionStorage.removeItem('dbb_login_notice')
    }
  }, [])

  if (user) return <Navigate to="/" replace/>

  async function submit(event) {
    event.preventDefault()
    setServerError('')
    setNotice('')
    const nextErrors = {}
    if (!username.trim()) nextErrors.username = t('validation.username.required')
    if (!password) nextErrors.password = t('validation.password.required')
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length) return

    setBusy(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (requestError) {
      const parsed = parseApiError(requestError, t)
      setServerError(parsed.message || t('login.error'))
    } finally {
      setBusy(false)
    }
  }

  return <div className="login-page">
    <div className="login-aurora" aria-hidden="true"/>
    <div className="login-language"><LanguageSwitch/></div>

    <section className="login-story">
      <BrandMark/>
      <div className="login-story__copy">
        <span className="kicker"><span/>{t('login.kicker')}</span>
        <h1>{t('login.hero1')}<em>{t('login.hero2')}</em></h1>
        <p>{t('login.description')}</p>
      </div>
      <div className="trust-row">
        <div><Fingerprint size={20}/><span><strong>{t('login.tamper')}</strong><small>{t('login.tamperSub')}</small></span></div>
        <div><ShieldCheck size={20}/><span><strong>{t('login.evidence')}</strong><small>{t('login.evidenceSub')}</small></span></div>
      </div>
    </section>

    <section className="login-panel-wrap">
      <div className="login-panel">
        <div className="login-panel__icon"><LockKeyhole size={22}/></div>
        <span className="eyebrow">{t('login.authorized')}</span>
        <h2>{t('login.title')}</h2>
        <p>{t('login.subtitle')}</p>
        {notice && <div className="alert alert--success"><ShieldCheck size={17}/><span>{notice}</span></div>}
        {serverError && <div className="alert alert--error"><span>{serverError}</span></div>}
        <form onSubmit={submit} className="auth-form" noValidate>
          <label className={`form-field ${errors.username ? 'form-field--error' : ''}`}>
            <span className="form-label">{t('login.username')}</span>
            <input autoFocus value={username} onChange={(event) => setUsername(event.target.value)} placeholder={t('login.usernamePlaceholder')} autoComplete="username"/>
            <FieldError message={errors.username}/>
          </label>
          <PasswordField
            label={t('login.password')}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            error={errors.password}
            autoComplete="current-password"
          />
          <button className="primary-button primary-button--auth" disabled={busy}>
            {busy ? t('login.authenticating') : <>{t('login.signin')}<ArrowRight className="rtl-flip" size={18}/></>}
          </button>
        </form>
        <div className="dbb-auth-switch">{/[؀-ۿ]/.test(t('login.title')) ? 'ليس لديك حساب؟' : 'Don’t have an account?'} <Link to="/register">{/[؀-ۿ]/.test(t('login.title')) ? 'إنشاء حساب' : 'Create account'}</Link></div>
        <div className="login-panel__foot"><span className="status-dot"/>{t('login.environment')}</div>
      </div>
    </section>
  </div>
}
