import {
  KeyRound,
  LockKeyhole,
  Pencil,
  Plus,
  Search,
  Shield,
  ShieldAlert,
  UserCheck,
  UserX,
  X,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { validateCreateUser, validateEditUser, validatePasswordChange } from '../lib/formValidation'
import FieldError from '../components/FieldError'
import PasswordField from '../components/PasswordField'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'

const emptyCreate = { username: '', full_name: '', email: '', password: '', role_id: '', is_active: true }

function Field({ label, error, children, help }) {
  return <label className={`form-field ${error ? 'form-field--error' : ''}`}>
    <span className="form-label">{label}</span>
    {children}
    <FieldError message={error}/>
    {help && !error && <small className="field-help">{help}</small>}
  </label>
}

export default function UsersPage() {
  const { user: currentUser, logout } = useAuth()
  const { t, roleName, formatDate } = useLanguage()
  const [items, setItems] = useState([])
  const [roles, setRoles] = useState([])
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [editUser, setEditUser] = useState(null)
  const [resetUser, setResetUser] = useState(null)
  const [form, setForm] = useState(emptyCreate)
  const [formErrors, setFormErrors] = useState({})
  const [editForm, setEditForm] = useState({})
  const [editErrors, setEditErrors] = useState({})
  const [passwordForm, setPasswordForm] = useState({ current_password: '', new_password: '', confirm_password: '' })
  const [passwordErrors, setPasswordErrors] = useState({})


  async function load(q = search) {
    setError('')
    try {
      const [usersResponse, rolesResponse] = await Promise.all([
        api.get('/users', { params: { search: q.trim() || undefined, limit: 100 } }),
        api.get('/roles'),
      ])
      setItems(usersResponse.data.items)
      setRoles(rolesResponse.data)
    } catch (requestError) {
      setError(parseApiError(requestError, t).message || t('users.loadError'))
    }
  }

  useEffect(() => { load('') }, [])

  function resetMessages() {
    setError('')
    setNotice('')
  }

  function openCreate() {
    resetMessages()
    setForm(emptyCreate)
    setFormErrors({})
    setCreateOpen(true)
  }

  async function create(event) {
    event.preventDefault()
    resetMessages()
    const localErrors = validateCreateUser(form, t)
    setFormErrors(localErrors)
    if (Object.keys(localErrors).length) return

    setBusy(true)
    try {
      const payload = {
        username: form.username.trim(),
        full_name: form.full_name.trim().replace(/\s+/g, ' '),
        email: form.email.trim().toLowerCase() || null,
        password: form.password,
        role_id: Number(form.role_id),
        is_active: true,
      }
      await api.post('/users', payload)
      setCreateOpen(false)
      setForm(emptyCreate)
      setFormErrors({})
      setNotice(t('users.createdSuccess'))
      await load(search)
    } catch (requestError) {
      const parsed = parseApiError(requestError, t)
      setFormErrors(parsed.fieldErrors)
      setError(parsed.message || t('users.createError'))
    } finally {
      setBusy(false)
    }
  }

  function isProtectedFromDisable(target) {
    if (target.id === currentUser?.id) return true
    if (target.role_code === 'ADMIN') return true
    return false
  }

  async function toggle(target) {
    resetMessages()
    if (target.is_active && isProtectedFromDisable(target)) {
      setError(target.id === currentUser?.id ? t('users.selfProtected') : t('users.lastAdminProtected'))
      return
    }
    setBusy(true)
    try {
      await api.patch(`/users/${target.id}`, { is_active: !target.is_active })
      setNotice(t('users.updatedSuccess'))
      await load(search)
    } catch (requestError) {
      setError(parseApiError(requestError, t).message || t('users.updateError'))
    } finally {
      setBusy(false)
    }
  }

  function openEdit(target) {
    resetMessages()
    setEditUser(target)
    setEditErrors({})
    setEditForm({
      full_name: target.full_name,
      email: target.email || '',
      role_id: String(target.role_id),
      is_active: target.is_active,
    })
  }

  async function saveEdit(event) {
    event.preventDefault()
    resetMessages()
    const localErrors = validateEditUser(editForm, t)
    setEditErrors(localErrors)
    if (Object.keys(localErrors).length) return

    const selectedRole = roles.find((role) => role.id === Number(editForm.role_id))
    if (editUser.id === currentUser?.id && editUser.role_code === 'ADMIN' && selectedRole?.code !== 'ADMIN') {
      setEditErrors({ role_id: t('errors.SELF_DEMOTE_FORBIDDEN') })
      return
    }
    if (editUser.role_code === 'ADMIN' && selectedRole?.code !== 'ADMIN') {
      setEditErrors({ role_id: t('errors.ADMIN_ACCOUNT_PROTECTED') })
      return
    }

    setBusy(true)
    try {
      await api.patch(`/users/${editUser.id}`, {
        full_name: editForm.full_name.trim().replace(/\s+/g, ' '),
        email: editForm.email.trim().toLowerCase() || null,
        role_id: Number(editForm.role_id),
        is_active: Boolean(editForm.is_active),
      })
      setEditUser(null)
      setEditErrors({})
      setNotice(t('users.updatedSuccess'))
      await load(search)
    } catch (requestError) {
      const parsed = parseApiError(requestError, t)
      setEditErrors(parsed.fieldErrors)
      setError(parsed.message || t('users.updateError'))
    } finally {
      setBusy(false)
    }
  }

  function openPassword(target) {
    resetMessages()
    setResetUser(target)
    setPasswordErrors({})
    setPasswordForm({ current_password: '', new_password: '', confirm_password: '' })
  }

  async function savePassword(event) {
    event.preventDefault()
    resetMessages()
    const ownPassword = resetUser.id === currentUser?.id
    const localErrors = validatePasswordChange(passwordForm, t, ownPassword)
    setPasswordErrors(localErrors)
    if (Object.keys(localErrors).length) return

    setBusy(true)
    try {
      if (ownPassword) {
        await api.post('/auth/change-password', {
          current_password: passwordForm.current_password,
          new_password: passwordForm.new_password,
        })
        sessionStorage.setItem('dbb_login_notice', t('login.passwordChanged'))
        setResetUser(null)
        logout({ remote: false })
        return
      }

      await api.post(`/users/${resetUser.id}/reset-password`, {
        new_password: passwordForm.new_password,
      })
      setResetUser(null)
      setNotice(t('users.passwordResetDone'))
    } catch (requestError) {
      const parsed = parseApiError(requestError, t)
      setPasswordErrors(parsed.fieldErrors)
      setError(parsed.message || t('users.resetError'))
    } finally {
      setBusy(false)
    }
  }

  return <div className="content-stack">
    <div className="page-head page-head--compact">
      <div>
        <span className="eyebrow">{t('users.eyebrow')}</span>
        <h1>{t('users.title')}</h1>
        <p>{t('users.subtitle')}</p>
      </div>
      <button className="primary-button primary-button--small" onClick={openCreate}>
        <Plus size={17}/> {t('users.new')}
      </button>
    </div>

    {error && <div className="alert alert--error"><ShieldAlert size={18}/><span>{error}</span></div>}
    {notice && <div className="alert alert--success"><UserCheck size={18}/><span>{notice}</span></div>}

    <section className="panel panel--table">
      <div className="table-toolbar">
        <div className="search-box">
          <Search size={17}/>
          <input
            placeholder={t('users.searchPlaceholder')}
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            onKeyDown={(event) => event.key === 'Enter' && load(search)}
          />
        </div>
        <button className="secondary-button" onClick={() => load(search)}>{t('users.search')}</button>
      </div>

      <div className="data-table-wrap">
        <table className="data-table">
          <thead><tr>
            <th>{t('users.identity')}</th>
            <th>{t('users.role')}</th>
            <th>{t('users.status')}</th>
            <th>{t('users.lastLogin')}</th>
            <th>{t('users.created')}</th>
            <th>{t('users.actions')}</th>
          </tr></thead>
          <tbody>
            {items.map((target) => {
              const protectedDisable = target.is_active && isProtectedFromDisable(target)
              const status = target.locked_until ? t('users.locked') : (target.is_active ? t('users.active') : t('users.disabled'))
              return <tr key={target.id}>
                <td>
                  <div className="identity-cell">
                    <div className="avatar avatar--table">{target.full_name?.[0]?.toUpperCase()}</div>
                    <div><strong>{target.full_name}</strong><small>@{target.username}{target.email ? ` · ${target.email}` : ''}</small></div>
                  </div>
                </td>
                <td><span className="role-pill"><Shield size={14}/>{roleName(target.role_code, target.role_name)}</span></td>
                <td><span className={`status-pill ${target.is_active ? 'status-pill--active' : 'status-pill--muted'}`}>{status}</span></td>
                <td>{target.last_login_at ? formatDate(target.last_login_at) : t('users.never')}</td>
                <td>{formatDate(target.created_at, { year: 'numeric', month: '2-digit', day: '2-digit' })}</td>
                <td>
                  <div className="row-actions">
                    <button className="icon-button" title={t('users.edit')} onClick={() => openEdit(target)}><Pencil size={16}/></button>
                    <button className="icon-button" title={target.id === currentUser?.id ? t('users.changeOwnPassword') : t('users.resetPassword')} onClick={() => openPassword(target)}><KeyRound size={16}/></button>
                    <button
                      className={`icon-button ${protectedDisable ? 'icon-button--disabled' : ''}`}
                      title={protectedDisable ? (target.id === currentUser?.id ? t('users.selfProtected') : t('users.lastAdminProtected')) : (target.is_active ? t('users.disable') : t('users.enable'))}
                      onClick={() => toggle(target)}
                      disabled={busy || protectedDisable}
                    >
                      {target.is_active ? <UserX size={17}/> : <UserCheck size={17}/>}
                    </button>
                  </div>
                </td>
              </tr>
            })}
            {!items.length && <tr><td colSpan="6"><div className="empty-row">{t('users.noResults')}</div></td></tr>}
          </tbody>
        </table>
      </div>
    </section>

    {createOpen && <div className="modal-backdrop">
      <div className="modal modal--user">
        <div className="modal__head">
          <div><span className="eyebrow">{t('users.createIdentity')}</span><h3>{t('users.newPlatformUser')}</h3></div>
          <button className="icon-button" onClick={() => setCreateOpen(false)}><X size={18}/></button>
        </div>
        <form className="form-grid" onSubmit={create} noValidate>
          <Field label={t('users.username')} error={formErrors.username}>
            <input value={form.username} onChange={(event) => setForm({ ...form, username: event.target.value })} aria-invalid={Boolean(formErrors.username)}/>
          </Field>
          <Field label={t('users.fullName')} error={formErrors.full_name}>
            <input value={form.full_name} onChange={(event) => setForm({ ...form, full_name: event.target.value })} aria-invalid={Boolean(formErrors.full_name)}/>
          </Field>
          <Field label={t('users.email')} error={formErrors.email}>
            <input type="email" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} aria-invalid={Boolean(formErrors.email)}/>
          </Field>
          <Field label={t('users.role')} error={formErrors.role_id}>
            <select value={form.role_id} onChange={(event) => setForm({ ...form, role_id: event.target.value })} aria-invalid={Boolean(formErrors.role_id)}>
              <option value="">{t('users.selectRole')}</option>
              {roles.map((role) => <option key={role.id} value={role.id}>{roleName(role.code, role.name)}</option>)}
            </select>
          </Field>
          <div className="span-2">
            <PasswordField
              label={t('users.tempPassword')}
              value={form.password}
              onChange={(event) => setForm({ ...form, password: event.target.value })}
              error={formErrors.password}
              help={t('users.passwordHelp')}
            />
          </div>
          <div className="modal__actions span-2">
            <button type="button" className="secondary-button" onClick={() => setCreateOpen(false)}>{t('users.cancel')}</button>
            <button className="primary-button primary-button--small" disabled={busy}><KeyRound size={16}/>{t('users.createSecure')}</button>
          </div>
        </form>
      </div>
    </div>}

    {editUser && <div className="modal-backdrop">
      <div className="modal modal--user">
        <div className="modal__head">
          <div><span className="eyebrow">@{editUser.username}</span><h3>{t('users.editUser')}</h3></div>
          <button className="icon-button" onClick={() => setEditUser(null)}><X size={18}/></button>
        </div>
        <form className="form-grid" onSubmit={saveEdit} noValidate>
          <Field label={t('users.fullName')} error={editErrors.full_name}>
            <input value={editForm.full_name || ''} onChange={(event) => setEditForm({ ...editForm, full_name: event.target.value })}/>
          </Field>
          <Field label={t('users.email')} error={editErrors.email}>
            <input type="email" value={editForm.email || ''} onChange={(event) => setEditForm({ ...editForm, email: event.target.value })}/>
          </Field>
          <Field label={t('users.role')} error={editErrors.role_id}>
            <select value={editForm.role_id || ''} disabled={editUser.role_code === 'ADMIN'} onChange={(event) => setEditForm({ ...editForm, role_id: event.target.value })}>
              {roles.map((role) => <option key={role.id} value={role.id}>{roleName(role.code, role.name)}</option>)}
            </select>
          </Field>
          <label className="switch-field">
            <span><strong>{t('users.status')}</strong><small>{editForm.is_active ? t('users.active') : t('users.disabled')}</small></span>
            <input
              type="checkbox"
              checked={Boolean(editForm.is_active)}
              disabled={editUser.id === currentUser?.id || editUser.role_code === 'ADMIN'}
              onChange={(event) => setEditForm({ ...editForm, is_active: event.target.checked })}
            />
            <i/>
          </label>
          <div className="modal__actions span-2">
            <button type="button" className="secondary-button" onClick={() => setEditUser(null)}>{t('users.cancel')}</button>
            <button className="primary-button primary-button--small" disabled={busy}>{t('users.saveChanges')}</button>
          </div>
        </form>
      </div>
    </div>}

    {resetUser && <div className="modal-backdrop">
      <div className="modal modal--password">
        <div className="modal__head">
          <div>
            <span className="eyebrow">@{resetUser.username}</span>
            <h3>{resetUser.id === currentUser?.id ? t('users.changeOwnPassword') : t('users.resetPassword')}</h3>
          </div>
          <button className="icon-button" onClick={() => setResetUser(null)}><X size={18}/></button>
        </div>
        <form className="password-form" onSubmit={savePassword} noValidate>
          {resetUser.id === currentUser?.id && <PasswordField
            label={t('users.currentPassword')}
            value={passwordForm.current_password}
            onChange={(event) => setPasswordForm({ ...passwordForm, current_password: event.target.value })}
            error={passwordErrors.current_password}
            autoComplete="current-password"
          />}
          <PasswordField
            label={t('users.newPassword')}
            value={passwordForm.new_password}
            onChange={(event) => setPasswordForm({ ...passwordForm, new_password: event.target.value })}
            error={passwordErrors.new_password}
            help={t('users.passwordHelp')}
          />
          <PasswordField
            label={t('users.confirmPassword')}
            value={passwordForm.confirm_password}
            onChange={(event) => setPasswordForm({ ...passwordForm, confirm_password: event.target.value })}
            error={passwordErrors.confirm_password}
          />
          <div className="modal__actions">
            <button type="button" className="secondary-button" onClick={() => setResetUser(null)}>{t('users.cancel')}</button>
            <button className="primary-button primary-button--small" disabled={busy}><LockKeyhole size={16}/>{resetUser.id === currentUser?.id ? t('shell.changePassword') : t('users.resetPassword')}</button>
          </div>
        </form>
      </div>
    </div>}
  </div>
}
