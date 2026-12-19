import { Check, Pencil, ShieldCheck, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'

export default function RolesPage() {
  const { hasPermission } = useAuth()
  const { t, roleName, roleDescription, permissionName } = useLanguage()
  const [roles, setRoles] = useState([])
  const [permissions, setPermissions] = useState([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [editing, setEditing] = useState(null)
  const [selected, setSelected] = useState([])
  const [busy, setBusy] = useState(false)
  const canManage = hasPermission('roles.manage')

  async function load() {
    setError('')
    try {
      const [rolesResponse, permissionsResponse] = await Promise.all([api.get('/roles'), api.get('/roles/permissions')])
      setRoles(rolesResponse.data)
      setPermissions(permissionsResponse.data)
    } catch (requestError) {
      setError(parseApiError(requestError, t).message || t('roles.loadError'))
    }
  }

  useEffect(() => { load() }, [])

  function openEditor(role) {
    setError('')
    setNotice('')
    setEditing(role)
    setSelected(role.permissions.map((permission) => permission.id))
  }

  function togglePermission(id) {
    setSelected((current) => current.includes(id) ? current.filter((value) => value !== id) : [...current, id])
  }

  async function save() {
    setBusy(true)
    setError('')
    try {
      await api.patch(`/roles/${editing.id}/permissions`, { permission_ids: selected })
      setEditing(null)
      setNotice(t('roles.updatedSuccess'))
      await load()
    } catch (requestError) {
      setError(parseApiError(requestError, t).message || t('roles.updateError'))
    } finally {
      setBusy(false)
    }
  }

  return <div className="content-stack">
    <div className="page-head page-head--compact"><div><span className="eyebrow">{t('roles.eyebrow')}</span><h1>{t('roles.title')}</h1><p>{t('roles.subtitle')}</p></div></div>
    {error && <div className="alert alert--error"><span>{error}</span></div>}
    {notice && <div className="alert alert--success"><Check size={17}/><span>{notice}</span></div>}

    <div className="role-grid">
      {roles.map((role) => <section className="role-card" key={role.id}>
        <div className="role-card__head">
          <div className="role-icon"><ShieldCheck size={20}/></div>
          <div><span className="role-code">{role.code}</span><h3>{roleName(role.code, role.name)}</h3></div>
          <span className="permission-count">{role.permissions.length} {t('roles.permissionCount')}</span>
        </div>
        <p>{roleDescription(role.code, role.description)}</p>
        <div className="permission-list">
          {role.permissions.map((permission) => <div key={permission.id}><Check size={14}/><span><strong>{permissionName(permission.code, permission.name)}</strong><small>{permission.code}</small></span></div>)}
        </div>
        {canManage && role.code !== 'ADMIN' && <button className="secondary-button role-edit-button" onClick={() => openEditor(role)}><Pencil size={15}/>{t('roles.editPermissions')}</button>}
        {role.code === 'ADMIN' && <div className="protected-note"><ShieldCheck size={14}/>{t('roles.adminProtected')}</div>}
      </section>)}
    </div>

    {editing && <div className="modal-backdrop">
      <div className="modal modal--wide">
        <div className="modal__head"><div><span className="eyebrow">{editing.code}</span><h3>{t('roles.permissions')}</h3></div><button className="icon-button" onClick={() => setEditing(null)}><X size={18}/></button></div>
        <div className="permission-editor">
          {permissions.map((permission) => <label key={permission.id} className={`permission-option ${selected.includes(permission.id) ? 'permission-option--active' : ''}`}>
            <input type="checkbox" checked={selected.includes(permission.id)} onChange={() => togglePermission(permission.id)}/>
            <span><strong>{permissionName(permission.code, permission.name)}</strong><small>{permission.code}</small></span>
          </label>)}
        </div>
        <div className="modal__actions"><button className="secondary-button" onClick={() => setEditing(null)}>{t('roles.cancel')}</button><button className="primary-button primary-button--small" onClick={save} disabled={busy}>{t('roles.savePermissions')}</button></div>
      </div>
    </div>}
  </div>
}
