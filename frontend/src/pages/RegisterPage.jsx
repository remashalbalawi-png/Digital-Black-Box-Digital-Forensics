import { ArrowRight, Fingerprint, ShieldCheck, UserPlus } from 'lucide-react'
import { useState } from 'react'
import { Link, Navigate } from 'react-router-dom'
import BrandMark from '../components/BrandMark'
import FieldError from '../components/FieldError'
import LanguageSwitch from '../components/LanguageSwitch'
import PasswordField from '../components/PasswordField'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'
import api from '../lib/api'

const copy = {
  en: {title:'Create your account', subtitle:'Create your Digital Black Box account.', name:'Full name', username:'Username', email:'Email address', password:'Password', confirm:'Confirm password', policy:'At least 10 characters and 3 of: uppercase, lowercase, numbers, symbols.', pending:'Your account activates immediately with demo operator permissions.', submit:'Create account', busy:'Creating account…', have:'Already have an account?', signin:'Sign in', done:'Account created', doneText:'Your account is active. You can sign in now.', required:'Enter a value.', nameBad:'Enter at least 2 characters.', userBad:'Use 3–100 letters, numbers, dots, underscores or hyphens.', emailBad:'Enter a valid email address.', passwordBad:'Your password does not meet the requirements.', mismatch:'Passwords do not match.', duplicate:'This username or email is already in use.', userExists:'This username is already in use.', emailExists:'This email address is already in use.', rate:'Too many attempts. Try again later.', unavailable:'Registration is temporarily unavailable. Contact the administrator.', failed:'Could not create the account. Check the details and try again.', invalid:'Check the highlighted fields.'},
  ar: {title:'إنشاء حساب جديد', subtitle:'أنشئ حسابك في نظام الصندوق الأسود الرقمي.', name:'الاسم الكامل', username:'اسم المستخدم', email:'البريد الإلكتروني', password:'كلمة المرور', confirm:'تأكيد كلمة المرور', policy:'١٠ أحرف على الأقل، وثلاثة أنواع من: أحرف كبيرة وصغيرة وأرقام ورموز.', pending:'يتم تفعيل حسابك تلقائيًا مع صلاحيات تشغيل النظام التجريبي.', submit:'إنشاء حساب', busy:'جارٍ إنشاء الحساب…', have:'لديك حساب بالفعل؟', signin:'تسجيل الدخول', done:'تم إنشاء الحساب', doneText:'تم تفعيل حسابك بنجاح. يمكنك تسجيل الدخول الآن.', required:'أدخل قيمة.', nameBad:'أدخل حرفين على الأقل.', userBad:'استخدم ٣–١٠٠ حرف لاتيني أو رقم أو نقطة أو شرطة أو شرطة سفلية.', emailBad:'أدخل بريدًا إلكترونيًا صحيحًا.', passwordBad:'كلمة المرور لا تحقق الشروط المطلوبة.', mismatch:'كلمتا المرور غير متطابقتين.', duplicate:'اسم المستخدم أو البريد الإلكتروني مستخدم بالفعل.', userExists:'اسم المستخدم مستخدم بالفعل.', emailExists:'البريد الإلكتروني مستخدم بالفعل.', rate:'محاولات كثيرة. حاول مرة أخرى لاحقًا.', unavailable:'التسجيل غير متاح مؤقتًا. تواصل مع مسؤول النظام.', failed:'تعذر إنشاء الحساب. تحقق من البيانات وحاول مجددًا.', invalid:'تحقق من الحقول المحددة.'}
}
const blank = {full_name:'', username:'', email:'', password:'', confirm_password:''}
const fieldMessages = {full_name:'nameBad',username:'userBad',email:'emailBad',password:'passwordBad',confirm_password:'mismatch'}

export default function RegisterPage(){
  const {user} = useAuth()
  const {t} = useLanguage()
  const ar = /[\u0600-\u06ff]/.test(t('login.title'))
  const c = copy[ar?'ar':'en']
  const [form,setForm] = useState(blank)
  const [errors,setErrors] = useState({})
  const [message,setMessage] = useState('')
  const [busy,setBusy] = useState(false)
  const [done,setDone] = useState(false)
  if(user) return <Navigate to="/" replace/>
  function change(key,value){setForm(old=>({...old,[key]:value}));setErrors(old=>({...old,[key]:undefined}));setMessage('')}
  async function submit(e){
    e.preventDefault(); if(busy)return; setMessage('')
    const next={}
    const name=form.full_name.trim().replace(/\s+/g,' '), username=form.username.trim(), email=form.email.trim().toLowerCase()
    if(name.length<2 || name.length>150)next.full_name='nameBad'
    if(!/^[A-Za-z0-9_.-]{3,100}$/.test(username))next.username='userBad'
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>255)next.email='emailBad'
    const p=form.password
    const groups=[/\p{Ll}/u.test(p),/\p{Lu}/u.test(p),/\p{Nd}/u.test(p),/[^\p{L}\p{N}]/u.test(p)].filter(Boolean).length
    if([...p].length<10||[...p].length>256||groups<3)next.password='passwordBad'
    if(p!==form.confirm_password||!form.confirm_password)next.confirm_password='mismatch'
    setErrors(next); if(Object.keys(next).length)return
    setBusy(true)
    try{
      const {data}=await api.post('/auth/register',{...form,full_name:name,username,email})
      if(data?.status!=='active')throw new Error('Unexpected registration response')
      setDone(true); setForm(blank)
    }catch(err){
      const detail=err.response?.data?.detail, code=detail?.code
      if(code==='USERNAME_EXISTS')setErrors({username:'userExists'})
      else if(code==='EMAIL_EXISTS')setErrors({email:'emailExists'})
      else if(err.response?.status===422){const fields={};for(const item of detail?.errors||[])if(fieldMessages[item.field])fields[item.field]=fieldMessages[item.field];setErrors(fields);setMessage('invalid')}
      else if(err.response?.status===409)setMessage('duplicate')
      else if(err.response?.status===429)setMessage('rate')
      else if(err.response?.status===503)setMessage('unavailable')
      else setMessage('failed')
    }finally{setBusy(false)}
  }
  function field(key,label,autoComplete,type='text',maxLength=150){return <label className={`form-field ${errors[key]?'form-field--error':''}`}><span className="form-label">{label}</span><input type={type} name={key} autoComplete={autoComplete} maxLength={maxLength} value={form[key]} onChange={e=>change(key,e.target.value)} disabled={busy} required aria-invalid={Boolean(errors[key])}/><FieldError message={c[errors[key]]}/></label>}
  return <div className="login-page dbb-register-page" dir={ar?'rtl':'ltr'}>
    <div className="login-aurora" aria-hidden="true"/><div className="login-language"><LanguageSwitch/></div>
    <section className="login-story"><BrandMark/><div className="login-story__copy"><span className="kicker"><span/>{t('login.kicker')}</span><h1>{t('login.hero1')}<em>{t('login.hero2')}</em></h1><p>{t('login.description')}</p></div><div className="trust-row"><div><Fingerprint size={20}/><span><strong>{t('login.tamper')}</strong><small>{t('login.tamperSub')}</small></span></div><div><ShieldCheck size={20}/><span><strong>{t('login.evidence')}</strong><small>{t('login.evidenceSub')}</small></span></div></div></section>
    <section className="login-panel-wrap"><div className="login-panel dbb-register-panel">
      <div className="login-panel__icon">{done?<ShieldCheck size={22}/>:<UserPlus size={22}/>}</div><span className="eyebrow">{t('login.authorized')}</span>
      <h2>{done?c.done:c.title}</h2><p>{done?c.doneText:c.subtitle}</p>
      {done?<Link className="primary-button primary-button--auth dbb-auth-link" to="/login">{c.signin}<ArrowRight size={18} className="rtl-flip"/></Link>:<>
        {message&&<div className="alert alert--error" role="alert">{c[message]}</div>}
        <form className="auth-form" onSubmit={submit} noValidate>
          {field('full_name',c.name,'name')}{field('username',c.username,'username','text',100)}{field('email',c.email,'email','email',255)}
          <PasswordField label={c.password} value={form.password} onChange={e=>change('password',e.target.value)} error={c[errors.password]} autoComplete="new-password"/>
          <small className="dbb-register-hint">{c.policy}</small>
          <PasswordField label={c.confirm} value={form.confirm_password} onChange={e=>change('confirm_password',e.target.value)} error={c[errors.confirm_password]} autoComplete="new-password"/>
          <div className="dbb-register-approval"><ShieldCheck size={17}/><span>{c.pending}</span></div>
          <button type="submit" className="primary-button primary-button--auth" disabled={busy}>{busy?c.busy:<>{c.submit}<ArrowRight size={18} className="rtl-flip"/></>}</button>
        </form><div className="dbb-auth-switch">{c.have} <Link to="/login">{c.signin}</Link></div>
      </>}
      <div className="login-panel__foot"><span className="status-dot"/>{t('login.environment')}</div>
    </div></section>
  </div>
}
