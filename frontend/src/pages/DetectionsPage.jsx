import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  FileLock2,
  Link2,
  Plus,
  RefreshCcw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'

const EMPTY_ASSET = { name: '', match_type: 'PATH_PREFIX', pattern: '', risk_score: 30, severity: 'HIGH', description: '' }

export default function DetectionsPage() {
  const { t, formatDate, formatNumber, eventTypeName, categoryName } = useLanguage()
  const { hasPermission } = useAuth()
  const canManage = hasPermission('detections.manage')
  const canCreateCase = hasPermission('cases.create')
  const [tab, setTab] = useState('incidents')
  const [summary, setSummary] = useState(null)
  const [incidents, setIncidents] = useState([])
  const [detail, setDetail] = useState(null)
  const [rules, setRules] = useState([])
  const [assets, setAssets] = useState([])
  const [baselines, setBaselines] = useState([])
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [showAsset, setShowAsset] = useState(false)
  const [assetForm, setAssetForm] = useState(EMPTY_ASSET)

  const activeCount = summary?.active_incidents || 0

  async function loadAll() {
    setLoading(true); setError('')
    try {
      const params = {}
      if (query.trim()) params.q = query.trim()
      if (statusFilter) params.status = statusFilter
      if (severityFilter) params.severity = severityFilter
      const [s, i, r, a, b] = await Promise.all([
        api.get('/detections/summary'),
        api.get('/detections/incidents', { params }),
        api.get('/detections/rules'),
        api.get('/detections/assets'),
        api.get('/detections/baselines'),
      ])
      setSummary(s.data); setIncidents(i.data || []); setRules(r.data || []); setAssets(a.data || []); setBaselines(b.data || [])
      if (detail) {
        const match = (i.data || []).find(row => row.id === detail.id)
        if (!match) setDetail(null)
      }
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setLoading(false) }
  }

  async function openIncident(id) {
    setError(''); setSuccess('')
    try { const { data } = await api.get(`/detections/incidents/${id}`); setDetail(data) }
    catch (e) { setError(parseApiError(e, t).message) }
  }

  useEffect(() => { loadAll() }, [])

  async function updateStatus(value) {
    if (!detail || !canManage) return
    setSaving(true); setError('')
    try {
      await api.patch(`/detections/incidents/${detail.id}`, { status: value })
      await loadAll(); await openIncident(detail.id)
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  async function createCaseFromIncident() {
    if (!detail || !canCreateCase) return
    setSaving(true); setError(''); setSuccess('')
    try {
      const { data } = await api.post(`/detections/incidents/${detail.id}/case`, {})
      setSuccess(data.message || t('detections.caseLinked'))
      await loadAll(); await openIncident(detail.id)
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  async function createAsset(e) {
    e.preventDefault(); setSaving(true); setError('')
    try {
      await api.post('/detections/assets', { ...assetForm, name: assetForm.name.trim(), pattern: assetForm.pattern.trim(), description: assetForm.description.trim() || null, risk_score: Number(assetForm.risk_score) })
      setShowAsset(false); setAssetForm(EMPTY_ASSET); await loadAll()
    } catch (e2) { setError(parseApiError(e2, t).message) }
    finally { setSaving(false) }
  }

  async function setAssetActive(asset, isActive) {
    if (!canManage) return
    setSaving(true); setError(''); setSuccess('')
    try {
      await api.patch(`/detections/assets/${asset.id}`, { is_active: isActive })
      setSuccess(isActive ? t('detections.assetEnabled') : t('detections.assetDisabled'))
      await loadAll()
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  async function toggleRule(rule) {
    if (!canManage) return
    setSaving(true); setError('')
    try { await api.patch(`/detections/rules/${rule.id}`, { is_enabled: !rule.is_enabled }); await loadAll() }
    catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  async function rebuildBaselines() {
    if (!canManage) return
    setSaving(true); setError(''); setSuccess('')
    try { const { data } = await api.post('/detections/baselines/rebuild'); setSuccess(data.message); await loadAll() }
    catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  const tabs = [
    ['incidents', ShieldAlert, t('detections.incidents')],
    ['assets', FileLock2, t('detections.assets')],
    ['rules', SlidersHorizontal, t('detections.rules')],
    ['baselines', BrainCircuit, t('detections.baselines')],
  ]

  return <div className="content-stack detection-workbench">
    <div className="page-head page-head--compact">
      <div><span className="eyebrow">{t('detections.eyebrow')}</span><h1>{t('detections.title')}</h1><p>{t('detections.subtitle')}</p></div>
      <button className="secondary-button" onClick={loadAll} disabled={loading}><RefreshCcw size={15}/>{t('common.refresh')}</button>
    </div>

    {error && <div className="alert alert--error">{error}</div>}
    {success && <div className="alert alert--success">{success}</div>}

    <div className="detection-stat-grid">
      <Stat icon={Activity} label={t('detections.active')} value={formatNumber(activeCount)}/>
      <Stat icon={ShieldAlert} label={t('detections.critical')} value={formatNumber(summary?.critical_incidents)}/>
      <Stat icon={AlertTriangle} label={t('detections.high')} value={formatNumber(summary?.high_incidents)}/>
      <Stat icon={BrainCircuit} label={t('detections.rulesEnabled')} value={formatNumber(summary?.enabled_rules)}/>
      <Stat icon={FileLock2} label={t('detections.assetsProtected')} value={formatNumber(summary?.sensitive_assets)}/>
    </div>

    <div className="detail-tabs detection-tabs">{tabs.map(([key, Icon, label]) => <button key={key} className={tab === key ? 'is-active' : ''} onClick={() => setTab(key)}><Icon size={15}/>{label}</button>)}</div>

    {tab === 'incidents' && <>
      <section className="panel detection-filter-panel">
        <div className="search-box"><Search size={17}/><input value={query} onChange={e => setQuery(e.target.value)} onKeyDown={e => e.key === 'Enter' && loadAll()} placeholder={t('detections.searchPlaceholder')}/></div>
        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)}><option value="">{t('detections.allStatuses')}</option>{['OPEN','INVESTIGATING','CONTAINED','RESOLVED','FALSE_POSITIVE'].map(v => <option key={v} value={v}>{t(`incidentStatus.${v}`)}</option>)}</select>
        <select value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}><option value="">{t('events.allSeverities')}</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select>
        <button className="primary-button" onClick={loadAll}>{t('common.apply')}</button>
      </section>
      <div className="detection-layout">
        <section className="panel detection-list-panel">
          <div className="case-list-head"><strong>{t('detections.incidentList')}</strong><span>{formatNumber(incidents.length)}</span></div>
          <div className="case-list-scroll">
            {incidents.map(item => <button key={item.id} className={`incident-list-item ${detail?.id === item.id ? 'is-active' : ''}`} onClick={() => openIncident(item.id)}>
              <div className="incident-list-top"><strong>{item.incident_number}</strong><span className={`severity-pill severity-pill--${item.severity.toLowerCase()}`}>{item.risk_score}/100</span></div>
              <h3>{item.title}</h3><p>{[item.username,item.hostname].filter(Boolean).join(' · ') || '—'}</p>
              <div className="incident-list-meta"><span>{t(`incidentStatus.${item.status}`)}</span><span>{item.event_count} {t('cases.events')}</span><span>{item.rule_count} {t('detections.ruleHits')}</span></div>
              <small>{formatDate(item.last_seen_at)}</small>
            </button>)}
            {!incidents.length && <div className="empty-state"><ShieldAlert size={30}/><strong>{t('detections.noIncidents')}</strong><p>{t('detections.noIncidentsHint')}</p></div>}
          </div>
        </section>
        <section className="panel detection-detail-panel">
          {!detail ? <div className="empty-state detection-empty"><ShieldAlert size={34}/><strong>{t('detections.selectIncident')}</strong><p>{t('detections.selectIncidentHint')}</p></div> : <>
            <div className="detection-detail-head"><div><span className="eyebrow">{detail.incident_number}</span><h2>{detail.title}</h2><p>{detail.summary || '—'}</p></div><div className="incident-score"><span>{t('detections.riskScore')}</span><strong>{detail.risk_score}</strong><small>/100</small></div></div>
            <div className="detection-detail-actions">
              <select disabled={!canManage || saving} value={detail.status} onChange={e => updateStatus(e.target.value)}>{['OPEN','INVESTIGATING','CONTAINED','RESOLVED','FALSE_POSITIVE'].map(v => <option key={v} value={v}>{t(`incidentStatus.${v}`)}</option>)}</select>
              {canCreateCase && <button className="primary-button" onClick={createCaseFromIncident} disabled={saving || detail.case_id}><Link2 size={15}/>{detail.case_id ? t('detections.caseLinked') : t('detections.createCase')}</button>}
            </div>
            <div className="case-meta-grid"><Info label={t('events.user')} value={detail.username || '—'}/><Info label={t('events.device')} value={detail.hostname || '—'}/><Info label={t('detections.firstSeen')} value={formatDate(detail.first_seen_at)}/><Info label={t('detections.lastSeen')} value={formatDate(detail.last_seen_at)}/></div>
            <div className="incident-rules"><h3>{t('detections.triggeredRules')}</h3>{detail.rule_hits.map(hit => <article key={hit.id}><div><strong>{hit.rule_code}</strong><span>+{hit.score}</span></div><p>{hit.details?.reason || '—'}</p></article>)}</div>
            <div className="incident-timeline"><h3>{t('cases.timeline')}</h3>{detail.events.map((ev,index) => <article key={`${ev.event_id}-${index}`}><div className="incident-timeline-mark"><span/></div><div><div className="incident-timeline-top"><strong>{eventTypeName(ev.event_type)}</strong><time>{formatDate(ev.original_timestamp || ev.received_timestamp)}</time></div><p>{ev.activity_target || categoryName(ev.category)}</p><small>{ev.reason || ''}</small></div><b>+{ev.contribution_score}</b></article>)}</div>
          </>}
        </section>
      </div>
    </>}

    {tab === 'assets' && <section className="panel detection-config-panel"><div className="config-head"><div><h2>{t('detections.assets')}</h2><p>{t('detections.assetsHint')}</p></div>{canManage && <button className="primary-button" onClick={() => setShowAsset(true)}><Plus size={15}/>{t('detections.addAsset')}</button>}</div><div className="config-card-grid">{assets.map(a => <article key={a.id} className={!a.is_active ? 'is-disabled' : ''}><div className="config-card-top"><FileLock2 size={17}/><span className={`severity-pill severity-pill--${a.severity.toLowerCase()}`}>{a.risk_score}</span></div><h3>{a.name}</h3><code>{a.pattern}</code><p>{a.description || t('detections.noDescription')}</p><div className="config-card-foot"><span>{a.match_type}</span>{canManage && <button className="text-button" disabled={saving} onClick={() => setAssetActive(a, !a.is_active)}>{a.is_active ? t('common.disable') : t('common.enable')}</button>}</div></article>)}</div></section>}

    {tab === 'rules' && <section className="panel detection-config-panel"><div className="config-head"><div><h2>{t('detections.rules')}</h2><p>{t('detections.rulesHint')}</p></div></div><div className="rule-list">{rules.map(r => <article key={r.id}><div className="rule-main"><div><strong>{r.name}</strong><code>{r.code}</code></div><p>{r.description}</p></div><div className="rule-meta"><span className={`severity-pill severity-pill--${r.severity.toLowerCase()}`}>+{r.risk_score}</span><span>{r.rule_type}</span>{canManage && <button className={`toggle-button ${r.is_enabled ? 'is-on' : ''}`} onClick={() => toggleRule(r)} disabled={saving}>{r.is_enabled ? t('common.disable') : t('common.enable')}</button>}</div></article>)}</div></section>}

    {tab === 'baselines' && <section className="panel detection-config-panel"><div className="config-head"><div><h2>{t('detections.baselines')}</h2><p>{t('detections.baselinesHint')}</p></div>{canManage && <button className="secondary-button" onClick={rebuildBaselines} disabled={saving}><RefreshCcw size={15}/>{t('detections.rebuild')}</button>}</div><div className="baseline-table"><div className="baseline-row baseline-row--head"><span>{t('events.user')}</span><span>{t('detections.samples')}</span><span>{t('detections.knownDevices')}</span><span>{t('detections.usualHours')}</span><span>{t('detections.calculated')}</span></div>{baselines.map(b => <div className="baseline-row" key={b.id}><strong>{b.subject_key}</strong><span>{formatNumber(b.sample_count)}</span><span>{(b.known_hosts || []).join(', ') || '—'}</span><span>{b.usual_start_hour == null ? '—' : `${String(b.usual_start_hour).padStart(2,'0')}:00 – ${String(b.usual_end_hour).padStart(2,'0')}:59`}</span><span>{formatDate(b.calculated_at)}</span></div>)}</div></section>}

    {showAsset && <div className="modal-backdrop" onMouseDown={() => setShowAsset(false)}><div className="modal modal--wide" onMouseDown={e => e.stopPropagation()}><div className="modal__head"><div><span className="eyebrow">{t('detections.assetEyebrow')}</span><h3>{t('detections.addAsset')}</h3></div><button className="icon-button" onClick={() => setShowAsset(false)}><X size={18}/></button></div><form className="form-grid" onSubmit={createAsset}>
      <div className="stage5-help span-2">{t('detections.assetHelp')}</div>
      <label className="form-field span-2"><span className="form-label">{t('detections.assetName')}</span><input required minLength={2} value={assetForm.name} onChange={e => setAssetForm(v => ({...v,name:e.target.value}))} placeholder={t('detections.assetNamePlaceholder')}/></label>
      <label className="form-field"><span className="form-label">{t('detections.matchType')}</span><select value={assetForm.match_type} onChange={e => setAssetForm(v => ({...v,match_type:e.target.value}))}><option value="PATH_PREFIX">{t('detections.matchPathPrefix')}</option><option value="FILENAME">{t('detections.matchFilename')}</option><option value="GLOB">{t('detections.matchGlob')}</option></select><small className="field-help">{t(`detections.matchHelp.${assetForm.match_type}`)}</small></label>
      <label className="form-field"><span className="form-label">{t('detections.riskScore')}</span><input type="number" min="1" max="100" value={assetForm.risk_score} onChange={e => setAssetForm(v => ({...v,risk_score:e.target.value}))}/><small className="field-help">{t('detections.riskHelp')}</small></label>
      <label className="form-field span-2"><span className="form-label">{t('detections.pattern')}</span><input required value={assetForm.pattern} onChange={e => setAssetForm(v => ({...v,pattern:e.target.value}))} placeholder={assetForm.match_type === 'PATH_PREFIX' ? 'C:\\Users\\User\\Documents\\Sensitive\\' : assetForm.match_type === 'FILENAME' ? 'payroll.xlsx' : '*.pem'}/></label>
      <label className="form-field"><span className="form-label">{t('events.severity')}</span><select value={assetForm.severity} onChange={e => setAssetForm(v => ({...v,severity:e.target.value}))}>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select></label>
      <label className="form-field span-2"><span className="form-label">{t('cases.description')}</span><textarea value={assetForm.description} onChange={e => setAssetForm(v => ({...v,description:e.target.value}))} placeholder={t('detections.descriptionPlaceholder')}/></label>
      <div className="modal__actions span-2"><button type="button" className="secondary-button" onClick={() => setShowAsset(false)}>{t('common.cancel')}</button><button className="primary-button" disabled={saving}>{saving ? t('common.saving') : t('detections.addAsset')}</button></div>
    </form></div></div>}
  </div>
}

function Stat({icon:Icon,label,value}){return <div className="case-stat-card"><Icon size={17}/><span>{label}</span><strong>{value}</strong></div>}
function Info({label,value}){return <div className="detail-info"><span>{label}</span><strong>{value}</strong></div>}
