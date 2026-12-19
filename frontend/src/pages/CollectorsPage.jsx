import { Cable, Copy, KeyRound, Laptop, Plus, RadioTower, RefreshCcw, Server, Settings2, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useLanguage } from '../context/LanguageContext'
import FieldError from '../components/FieldError'

const emptyDevice = { name: '', platform: 'WINDOWS', environment: '', description: '' }
const emptyConnector = { name: '', collector_type: 'SYSLOG', description: '' }
const emptySource = { name: '', source_type: 'FIREWALL', collector_id: '', hostname: '', ip_address: '', environment: '', description: '' }

const connectorTypes = ['SYSLOG', 'API', 'CUSTOM']
const deviceTypes = ['WINDOWS', 'LINUX']
const externalSourceTypes = ['FIREWALL', 'DATABASE', 'APPLICATION', 'AUTHENTICATION', 'NETWORK', 'CLOUD', 'OTHER']

function validName(value) {
  const text = value.trim()
  return text.length >= 2 && text.length <= 150
}

function validIpv4(text) {
  const parts = text.split('.')
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)
}

function validIpv6(value) {
  const zoneIndex = value.indexOf('%')
  const text = zoneIndex >= 0 ? value.slice(0, zoneIndex) : value
  if (!text || (text.match(/::/g) || []).length > 1) return false
  const sides = text.split('::')
  const left = sides[0] ? sides[0].split(':') : []
  const right = sides.length > 1 && sides[1] ? sides[1].split(':') : []
  const all = [...left, ...right]
  let units = 0
  for (let i = 0; i < all.length; i += 1) {
    const part = all[i]
    if (part.includes('.')) {
      if (i !== all.length - 1 || !validIpv4(part)) return false
      units += 2
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return false
      units += 1
    }
  }
  return sides.length === 2 ? units < 8 : units === 8
}

function validIp(value) {
  const text = value.trim()
  if (!text) return true
  return text.includes(':') ? validIpv6(text) : validIpv4(text)
}

export default function CollectorsPage() {
  const { t, formatDate } = useLanguage()
  const [collectors, setCollectors] = useState([])
  const [sources, setSources] = useState([])
  const [tab, setTab] = useState('connectors')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [deviceOpen, setDeviceOpen] = useState(false)
  const [connectorOpen, setConnectorOpen] = useState(false)
  const [sourceOpen, setSourceOpen] = useState(false)
  const [deviceForm, setDeviceForm] = useState(emptyDevice)
  const [connectorForm, setConnectorForm] = useState(emptyConnector)
  const [sourceForm, setSourceForm] = useState(emptySource)
  const [fieldErrors, setFieldErrors] = useState({})
  const [secret, setSecret] = useState(null)

  async function load() {
    setError('')
    try {
      const [c, s] = await Promise.all([api.get('/collectors'), api.get('/sources')])
      setCollectors(c.data)
      setSources(s.data)
    } catch (e) {
      setError(parseApiError(e, t).message)
    }
  }

  useEffect(() => { load() }, [])

  const connectors = useMemo(() => collectors.filter(c => connectorTypes.includes(c.collector_type)), [collectors])
  const devices = useMemo(() => collectors.filter(c => deviceTypes.includes(c.collector_type)), [collectors])
  const activeConnectors = useMemo(() => connectors.filter(c => c.status !== 'DISABLED'), [connectors])
  const onlineDevices = useMemo(() => devices.filter(c => c.effective_status === 'ONLINE').length, [devices])

  function applyApiError(err) {
    const parsed = parseApiError(err, t)
    setError(parsed.message)
    setFieldErrors(parsed.fieldErrors || {})
  }

  async function createDevice(e) {
    e.preventDefault(); setError(''); setNotice(''); setFieldErrors({})
    const errors = {}
    if (!validName(deviceForm.name)) errors.name = t('validation.deviceName')
    if (!deviceTypes.includes(deviceForm.platform)) errors.platform = t('validation.platform')
    if (deviceForm.environment.length > 100) errors.environment = t('validation.environment')
    if (deviceForm.description.length > 1000) errors.description = t('validation.description')
    if (Object.keys(errors).length) { setFieldErrors(errors); setError(t('errors.validation')); return }
    setBusy(true)
    try {
      const { data } = await api.post('/collectors/devices', {
        name: deviceForm.name.trim(),
        platform: deviceForm.platform,
        environment: deviceForm.environment.trim() || null,
        description: deviceForm.description.trim() || null,
      })
      setDeviceOpen(false)
      setDeviceForm(emptyDevice)
      setSecret({
        collector_uuid: data.collector.collector_uuid,
        enrollment_token: data.enrollment_token,
        expires_at: data.expires_at,
        name: data.collector.name,
      })
      setNotice(t('devices.created'))
      await load()
      setTab('devices')
    } catch (e2) { applyApiError(e2) }
    finally { setBusy(false) }
  }

  async function createConnector(e) {
    e.preventDefault(); setError(''); setNotice(''); setFieldErrors({})
    const errors = {}
    if (!validName(connectorForm.name)) errors.name = t('validation.connectorName')
    if (!connectorTypes.includes(connectorForm.collector_type)) errors.collector_type = t('validation.connectorType')
    if (connectorForm.description.length > 1000) errors.description = t('validation.description')
    if (Object.keys(errors).length) { setFieldErrors(errors); setError(t('errors.validation')); return }
    setBusy(true)
    try {
      const { data } = await api.post('/collectors', {
        name: connectorForm.name.trim(),
        collector_type: connectorForm.collector_type,
        description: connectorForm.description.trim() || null,
      })
      setConnectorOpen(false)
      setConnectorForm(emptyConnector)
      setSecret({ collector_uuid: data.collector_uuid, api_key: data.api_key, name: data.name, connector_type: data.collector_type })
      setNotice(t('connectors.created'))
      await load()
      setTab('connectors')
    } catch (e2) { applyApiError(e2) }
    finally { setBusy(false) }
  }

  async function createSource(e) {
    e.preventDefault(); setError(''); setNotice(''); setFieldErrors({})
    const errors = {}
    if (!validName(sourceForm.name)) errors.name = t('validation.sourceName')
    if (!externalSourceTypes.includes(sourceForm.source_type)) errors.source_type = t('validation.sourceType')
    if (!sourceForm.collector_id) errors.collector_id = t('sources.connectorRequired')
    if (!validIp(sourceForm.ip_address)) errors.ip_address = t('validation.ip')
    if (sourceForm.hostname.length > 255) errors.hostname = t('validation.hostname')
    if (sourceForm.environment.length > 100) errors.environment = t('validation.environment')
    if (sourceForm.description.length > 1000) errors.description = t('validation.description')
    if (Object.keys(errors).length) { setFieldErrors(errors); setError(t('errors.validation')); return }
    setBusy(true)
    try {
      await api.post('/sources', {
        name: sourceForm.name.trim(),
        source_type: sourceForm.source_type,
        collector_id: Number(sourceForm.collector_id),
        hostname: sourceForm.hostname.trim() || null,
        ip_address: sourceForm.ip_address.trim() || null,
        environment: sourceForm.environment.trim() || null,
        description: sourceForm.description.trim() || null,
      })
      setSourceOpen(false)
      setSourceForm(emptySource)
      setNotice(t('sources.created'))
      await load()
      setTab('sources')
    } catch (e2) { applyApiError(e2) }
    finally { setBusy(false) }
  }

  async function toggleCollector(item) {
    setError(''); setNotice(''); setBusy(true)
    try {
      const status = item.status === 'DISABLED' ? 'UNKNOWN' : 'DISABLED'
      await api.patch(`/collectors/${item.id}`, { status })
      setNotice(status === 'DISABLED' ? t('collectors.disabled') : t('collectors.enabled'))
      await load()
    } catch (e) { applyApiError(e) }
    finally { setBusy(false) }
  }

  async function rotateKey(item) {
    if (!window.confirm(t('connectors.rotateConfirm'))) return
    setBusy(true); setError('')
    try {
      const { data } = await api.post(`/collectors/${item.id}/regenerate-key`)
      setSecret({ collector_uuid: data.collector_uuid, api_key: data.api_key, name: item.name, connector_type: item.collector_type })
    } catch (e) { applyApiError(e) }
    finally { setBusy(false) }
  }

  async function generateEnrollment(item) {
    setError(''); setNotice(''); setBusy(true)
    try {
      const { data } = await api.post(`/collectors/${item.id}/enrollment-token`)
      setSecret({ collector_uuid: data.collector_uuid, enrollment_token: data.enrollment_token, expires_at: data.expires_at, name: item.name })
      setNotice(t('devices.enrollmentCreated'))
    } catch (e) { applyApiError(e) }
    finally { setBusy(false) }
  }

  async function toggleSource(item) {
    setBusy(true); setError('')
    try {
      await api.patch(`/sources/${item.id}`, { is_active: !item.is_active })
      await load()
    } catch (e) { applyApiError(e) }
    finally { setBusy(false) }
  }

  function copy(value) {
    navigator.clipboard?.writeText(value)
    setNotice(t('common.copied'))
  }

  function openDevice() { setFieldErrors({}); setError(''); setDeviceOpen(true) }
  function openConnector() { setFieldErrors({}); setError(''); setConnectorOpen(true) }
  function openSource() { setFieldErrors({}); setError(''); setSourceOpen(true) }

  const collectorTypeName = (type) => t(`collectorType.${type}`)
  const sourceTypeName = (type) => t(`sourceType.${type}`)

  return <div className="content-stack">
    <div className="page-head page-head--compact">
      <div><span className="eyebrow">{t('collectors.eyebrow')}</span><h1>{t('collectors.title')}</h1><p>{t('collectors.subtitle')}</p></div>
      <div className="page-actions">
        <button className="secondary-button" onClick={load} disabled={busy}><RefreshCcw size={16}/>{t('common.refresh')}</button>
        {tab === 'connectors' && <button className="primary-button primary-button--small" onClick={openConnector}><Cable size={16}/>{t('connectors.add')}</button>}
        {tab === 'devices' && <button className="primary-button primary-button--small" onClick={openDevice}><Plus size={17}/>{t('devices.add')}</button>}
        {tab === 'sources' && <button className="primary-button primary-button--small" onClick={openSource} disabled={!activeConnectors.length}><Plus size={17}/>{t('sources.addExternal')}</button>}
      </div>
    </div>

    <div className="mini-metrics">
      <div><span>{t('connectors.total')}</span><strong>{connectors.length}</strong></div>
      <div><span>{t('devices.onlineMetric')}</span><strong>{onlineDevices}/{devices.length}</strong></div>
      <div><span>{t('sources.total')}</span><strong>{sources.length}</strong></div>
      <div><span>{t('sources.active')}</span><strong>{sources.filter(s => s.is_active).length}</strong></div>
    </div>

    {error && <div className="alert alert--error">{error}</div>}
    {notice && <div className="alert alert--success">{notice}</div>}

    <section className="panel panel--table">
      <div className="tab-strip">
        <button className={tab === 'connectors' ? 'tab-button tab-button--active' : 'tab-button'} onClick={() => setTab('connectors')}><Cable size={16}/>{t('connectors.tab')}</button>
        <button className={tab === 'devices' ? 'tab-button tab-button--active' : 'tab-button'} onClick={() => setTab('devices')}><Laptop size={16}/>{t('devices.tab')}</button>
        <button className={tab === 'sources' ? 'tab-button tab-button--active' : 'tab-button'} onClick={() => setTab('sources')}><Server size={16}/>{t('sources.tab')}</button>
      </div>

      {tab === 'connectors' && <div className="data-table-wrap"><table className="data-table"><thead><tr><th>{t('connectors.name')}</th><th>{t('connectors.type')}</th><th>{t('collectors.status')}</th><th>{t('collectors.sources')}</th><th>{t('connectors.lastActivity')}</th><th>{t('common.actions')}</th></tr></thead><tbody>
        {connectors.map(item => <tr key={item.id}><td><div className="identity-cell"><div className="device-icon"><RadioTower size={17}/></div><div><strong>{item.name}</strong><small>{item.description || item.collector_uuid}</small></div></div></td><td><span className="mono-badge">{collectorTypeName(item.collector_type)}</span></td><td><span className={`health-pill health-pill--${item.effective_status.toLowerCase()}`}>{t(`status.${item.effective_status}`)}</span></td><td>{item.source_count}</td><td>{item.last_seen_at ? formatDate(item.last_seen_at) : t('common.never')}</td><td><div className="row-actions"><button className="icon-button" title={t('connectors.rotateKey')} onClick={() => rotateKey(item)} disabled={busy}><KeyRound size={16}/></button><button className="icon-button" title={item.status === 'DISABLED' ? t('common.enable') : t('common.disable')} onClick={() => toggleCollector(item)} disabled={busy}><Settings2 size={16}/></button></div></td></tr>)}
        {!connectors.length && <tr><td className="empty-row" colSpan="6">{t('connectors.empty')}</td></tr>}
      </tbody></table></div>}

      {tab === 'devices' && <div className="data-table-wrap"><table className="data-table"><thead><tr><th>{t('devices.name')}</th><th>{t('devices.platform')}</th><th>{t('devices.currentIp')}</th><th>{t('collectors.hostname')}</th><th>{t('devices.agentVersion')}</th><th>{t('collectors.status')}</th><th>{t('devices.events')}</th><th>{t('devices.integrity')}</th><th>{t('collectors.lastSeen')}</th><th>{t('common.actions')}</th></tr></thead><tbody>
        {devices.map(item => <tr key={item.id}><td><div className="identity-cell"><div className="device-icon"><Laptop size={17}/></div><div><strong>{item.name}</strong><small>{item.primary_source_name || item.collector_uuid}</small></div></div></td><td><span className="mono-badge">{collectorTypeName(item.collector_type)}</span><small className="table-sub">{item.operating_system || '—'}</small></td><td>{item.ip_address || '—'}</td><td>{item.hostname || '—'}</td><td><span className="mono-inline">{item.version || '—'}</span></td><td><span className={`health-pill health-pill--${item.effective_status.toLowerCase()}`}>{t(`status.${item.effective_status}`)}</span></td><td>{item.event_count ?? 0}</td><td><span className={`health-pill health-pill--${(item.integrity_status || 'unknown').toLowerCase()}`}>{item.integrity_status ? t(`status.${item.integrity_status}`) : '—'}</span></td><td>{item.last_seen_at ? formatDate(item.last_seen_at) : t('common.never')}</td><td><div className="row-actions"><button className="icon-button" title={t('devices.enrollment')} onClick={() => generateEnrollment(item)} disabled={busy}><RadioTower size={16}/></button><button className="icon-button" title={item.status === 'DISABLED' ? t('common.enable') : t('common.disable')} onClick={() => toggleCollector(item)} disabled={busy}><Settings2 size={16}/></button></div></td></tr>)}
        {!devices.length && <tr><td className="empty-row" colSpan="10">{t('devices.empty')}</td></tr>}
      </tbody></table></div>}

      {tab === 'sources' && <div className="data-table-wrap"><table className="data-table"><thead><tr><th>{t('sources.name')}</th><th>{t('sources.type')}</th><th>{t('sources.connector')}</th><th>{t('sources.host')}</th><th>{t('sources.environment')}</th><th>{t('sources.lastEvent')}</th><th>{t('sources.status')}</th><th>{t('common.actions')}</th></tr></thead><tbody>
        {sources.map(item => <tr key={item.id}><td><div className="identity-cell"><div className="device-icon"><Server size={17}/></div><div><strong>{item.name}</strong><small>{item.source_uuid}</small></div></div></td><td><span className="mono-badge">{sourceTypeName(item.source_type)}</span></td><td>{item.collector_name || '—'}</td><td>{item.hostname || item.ip_address || '—'}</td><td>{item.environment || '—'}</td><td>{item.last_event_at ? formatDate(item.last_event_at) : t('common.never')}</td><td><span className={`status-pill ${item.is_active ? 'status-pill--active' : 'status-pill--muted'}`}>{item.is_active ? t('status.ACTIVE') : t('status.DISABLED')}</span></td><td><button className="secondary-button compact-button" onClick={() => toggleSource(item)} disabled={busy}>{item.is_active ? t('common.disable') : t('common.enable')}</button></td></tr>)}
        {!sources.length && <tr><td className="empty-row" colSpan="8">{t('sources.empty')}</td></tr>}
      </tbody></table></div>}
    </section>

    {deviceOpen && <div className="modal-backdrop"><div className="modal"><div className="modal__head"><div><span className="eyebrow">{t('devices.createEyebrow')}</span><h3>{t('devices.createTitle')}</h3></div><button className="icon-button" onClick={() => setDeviceOpen(false)}><X size={18}/></button></div><div className="secret-warning">{t('devices.autoIdentityNote')}</div><form className="form-grid" onSubmit={createDevice} noValidate>
      <label className={`form-field ${fieldErrors.name ? 'form-field--error' : ''}`}><span className="form-label">{t('devices.name')}</span><input autoFocus maxLength="150" value={deviceForm.name} onChange={e => setDeviceForm({...deviceForm, name:e.target.value})} placeholder="FINANCE-PC-01"/><FieldError message={fieldErrors.name}/></label>
      <label className={`form-field ${fieldErrors.platform ? 'form-field--error' : ''}`}><span className="form-label">{t('devices.platform')}</span><select value={deviceForm.platform} onChange={e => setDeviceForm({...deviceForm, platform:e.target.value})}>{deviceTypes.map(v => <option key={v} value={v}>{collectorTypeName(v)}</option>)}</select><FieldError message={fieldErrors.platform}/></label>
      <label className={`form-field span-2 ${fieldErrors.environment ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.environment')} <small>{t('common.optional')}</small></span><input maxLength="100" value={deviceForm.environment} onChange={e => setDeviceForm({...deviceForm, environment:e.target.value})} placeholder={t('sources.environmentPlaceholder')}/><FieldError message={fieldErrors.environment}/></label>
      <label className={`form-field span-2 ${fieldErrors.description ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.description')} <small>{t('common.optional')}</small></span><textarea maxLength="1000" rows="3" value={deviceForm.description} onChange={e => setDeviceForm({...deviceForm, description:e.target.value})}/><FieldError message={fieldErrors.description}/></label>
      <div className="modal__actions span-2"><button type="button" className="secondary-button" onClick={() => setDeviceOpen(false)}>{t('common.cancel')}</button><button className="primary-button primary-button--small" disabled={busy}>{busy ? t('common.saving') : t('devices.create')}</button></div>
    </form></div></div>}

    {connectorOpen && <div className="modal-backdrop"><div className="modal"><div className="modal__head"><div><span className="eyebrow">{t('connectors.createEyebrow')}</span><h3>{t('connectors.createTitle')}</h3></div><button className="icon-button" onClick={() => setConnectorOpen(false)}><X size={18}/></button></div><div className="secret-warning">{t('connectors.explain')}</div><form className="form-grid" onSubmit={createConnector} noValidate>
      <label className={`form-field ${fieldErrors.name ? 'form-field--error' : ''}`}><span className="form-label">{t('connectors.name')}</span><input autoFocus maxLength="150" value={connectorForm.name} onChange={e => setConnectorForm({...connectorForm, name:e.target.value})} placeholder="HQ-SYSLOG"/><FieldError message={fieldErrors.name}/></label>
      <label className={`form-field ${fieldErrors.collector_type ? 'form-field--error' : ''}`}><span className="form-label">{t('connectors.type')}</span><select value={connectorForm.collector_type} onChange={e => setConnectorForm({...connectorForm, collector_type:e.target.value})}>{connectorTypes.map(v => <option key={v} value={v}>{collectorTypeName(v)}</option>)}</select><FieldError message={fieldErrors.collector_type}/></label>
      <label className={`form-field span-2 ${fieldErrors.description ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.description')} <small>{t('common.optional')}</small></span><textarea maxLength="1000" rows="3" value={connectorForm.description} onChange={e => setConnectorForm({...connectorForm, description:e.target.value})}/><FieldError message={fieldErrors.description}/></label>
      <div className="modal__actions span-2"><button type="button" className="secondary-button" onClick={() => setConnectorOpen(false)}>{t('common.cancel')}</button><button className="primary-button primary-button--small" disabled={busy}>{busy ? t('common.saving') : t('connectors.create')}</button></div>
    </form></div></div>}

    {sourceOpen && <div className="modal-backdrop"><div className="modal modal--wide"><div className="modal__head"><div><span className="eyebrow">{t('sources.createEyebrow')}</span><h3>{t('sources.createExternalTitle')}</h3></div><button className="icon-button" onClick={() => setSourceOpen(false)}><X size={18}/></button></div><div className="secret-warning">{t('sources.externalNote')}</div><form className="form-grid" onSubmit={createSource} noValidate>
      <label className={`form-field ${fieldErrors.name ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.name')}</span><input maxLength="150" value={sourceForm.name} onChange={e => setSourceForm({...sourceForm, name:e.target.value})}/><FieldError message={fieldErrors.name}/></label>
      <label className={`form-field ${fieldErrors.source_type ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.type')}</span><select value={sourceForm.source_type} onChange={e => setSourceForm({...sourceForm, source_type:e.target.value})}>{externalSourceTypes.map(v => <option key={v} value={v}>{sourceTypeName(v)}</option>)}</select><FieldError message={fieldErrors.source_type}/></label>
      <label className={`form-field ${fieldErrors.collector_id ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.connector')}</span><select value={sourceForm.collector_id} onChange={e => setSourceForm({...sourceForm, collector_id:e.target.value})}><option value="">{t('sources.selectConnector')}</option>{activeConnectors.map(c => <option key={c.id} value={c.id}>{c.name} · {collectorTypeName(c.collector_type)}</option>)}</select><FieldError message={fieldErrors.collector_id}/></label>
      <label className={`form-field ${fieldErrors.hostname ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.hostname')} <small>{t('common.optional')}</small></span><input maxLength="255" value={sourceForm.hostname} onChange={e => setSourceForm({...sourceForm, hostname:e.target.value})}/><FieldError message={fieldErrors.hostname}/></label>
      <label className={`form-field ${fieldErrors.ip_address ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.ip')} <small>{t('common.optional')}</small></span><input value={sourceForm.ip_address} onChange={e => setSourceForm({...sourceForm, ip_address:e.target.value})} placeholder="192.168.1.1"/><FieldError message={fieldErrors.ip_address}/></label>
      <label className={`form-field ${fieldErrors.environment ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.environment')} <small>{t('common.optional')}</small></span><input maxLength="100" value={sourceForm.environment} onChange={e => setSourceForm({...sourceForm, environment:e.target.value})} placeholder={t('sources.environmentPlaceholder')}/><FieldError message={fieldErrors.environment}/></label>
      <label className={`form-field span-2 ${fieldErrors.description ? 'form-field--error' : ''}`}><span className="form-label">{t('sources.description')} <small>{t('common.optional')}</small></span><textarea maxLength="1000" rows="3" value={sourceForm.description} onChange={e => setSourceForm({...sourceForm, description:e.target.value})}/><FieldError message={fieldErrors.description}/></label>
      <div className="modal__actions span-2"><button type="button" className="secondary-button" onClick={() => setSourceOpen(false)}>{t('common.cancel')}</button><button className="primary-button primary-button--small" disabled={busy}>{busy ? t('common.saving') : t('sources.create')}</button></div>
    </form></div></div>}

    {secret && <div className="modal-backdrop"><div className="modal modal--password"><div className="modal__head"><div><span className="eyebrow">{t('collectors.secretEyebrow')}</span><h3>{secret.enrollment_token ? t('devices.linkTitle') : t('connectors.secretTitle')}</h3></div><button className="icon-button" onClick={() => setSecret(null)}><X size={18}/></button></div><div className="secret-warning">{secret.enrollment_token ? t('devices.enrollmentWarning') : t('connectors.secretWarning')}</div><div className="secret-block"><span>{secret.enrollment_token ? t('devices.agentUuid') : t('connectors.uuid')}</span><code>{secret.collector_uuid}</code><button onClick={() => copy(secret.collector_uuid)}><Copy size={15}/></button></div>{secret.enrollment_token ? <><div className="secret-block"><span>{t('devices.enrollmentToken')}</span><code>{secret.enrollment_token}</code><button onClick={() => copy(secret.enrollment_token)}><Copy size={15}/></button></div><div className="secret-meta">{t('devices.expires')}: {formatDate(secret.expires_at)}</div></> : <><div className="secret-block"><span>{t('connectors.apiKey')}</span><code>{secret.api_key}</code><button onClick={() => copy(secret.api_key)}><Copy size={15}/></button></div><div className="secret-meta">{secret.connector_type === 'SYSLOG' ? t('connectors.syslogKeyNote') : t('connectors.apiKeyNote')}</div></>}<div className="modal__actions"><button className="primary-button primary-button--small" onClick={() => setSecret(null)}>{t('common.done')}</button></div></div></div>}
  </div>
}
