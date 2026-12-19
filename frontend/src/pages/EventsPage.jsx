import {
  Activity,
  ArrowLeftRight,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Eye,
  FileText,
  Filter,
  List,
  LogIn,
  LogOut,
  Network,
  RotateCcw,
  Search,
  ShieldCheck,
  UnlockKeyhole,
  UserRoundX,
  Wifi,
  WifiOff,
  X,
  BriefcaseBusiness,
  CheckCircle2,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useLanguage } from '../context/LanguageContext'
import { useAuth } from '../context/AuthContext'

const EMPTY_FILTERS = {
  deviceId: '',
  sourceId: '',
  severity: '',
  category: '',
  eventType: '',
  username: '',
  verificationStatus: '',
  start: '',
  end: '',
}

const QUICK_CATEGORIES = ['', 'FILE_SYSTEM', 'AUTHENTICATION', 'NETWORK', 'COLLECTOR_HEALTH']

export default function EventsPage() {
  const { t, eventTypeName, categoryName, formatDate, formatNumber, isRTL } = useLanguage()
  const [items, setItems] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [query, setQuery] = useState('')
  const [filters, setFilters] = useState(EMPTY_FILTERS)
  const [options, setOptions] = useState({ devices: [], sources: [], categories: [], event_types: [] })
  const [error, setError] = useState('')
  const [detail, setDetail] = useState(null)
  const [detailTab, setDetailTab] = useState('summary')
  const [viewMode, setViewMode] = useState('table')
  const [loading, setLoading] = useState(false)
  const limit = 50

  const visibleSources = useMemo(() => {
    if (!filters.deviceId) return options.sources
    return options.sources.filter(source => String(source.collector_id || '') === String(filters.deviceId))
  }, [options.sources, filters.deviceId])

  const activeFilterCount = useMemo(() => {
    return Object.values(filters).filter(Boolean).length + (query.trim() ? 1 : 0)
  }, [filters, query])

  function apiTimestamp(value) {
    if (!value) return undefined
    const parsed = new Date(value)
    return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString()
  }

  async function loadFilterOptions() {
    try {
      const { data } = await api.get('/events/filter-options')
      setOptions(data)
    } catch (e) {
      setError(parseApiError(e, t).message)
    }
  }

  async function load(nextPage = page, overrideFilters = filters, overrideQuery = query) {
    setLoading(true)
    setError('')
    try {
      const { data } = await api.get('/events', {
        params: {
          page: nextPage,
          limit,
          q: overrideQuery || undefined,
          collector_id: overrideFilters.deviceId || undefined,
          source_id: overrideFilters.sourceId || undefined,
          severity: overrideFilters.severity || undefined,
          category: overrideFilters.category || undefined,
          event_type: overrideFilters.eventType || undefined,
          username: overrideFilters.username || undefined,
          verification_status: overrideFilters.verificationStatus || undefined,
          start: apiTimestamp(overrideFilters.start),
          end: apiTimestamp(overrideFilters.end),
        },
      })
      setItems(data.items)
      setTotal(data.total)
      setPage(data.page)
    } catch (e) {
      setError(parseApiError(e, t).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadFilterOptions()
    load(1)
  }, [])

  async function openDetail(id) {
    try {
      const { data } = await api.get(`/events/${id}`)
      setDetail(data)
      setDetailTab('summary')
    } catch (e) {
      setError(parseApiError(e, t).message)
    }
  }

  function updateFilter(name, value) {
    setFilters(current => {
      const next = { ...current, [name]: value }
      if (name === 'deviceId') next.sourceId = ''
      return next
    })
  }

  function chooseCategory(category) {
    const next = { ...filters, category }
    setFilters(next)
    load(1, next)
  }

  function resetFilters() {
    setQuery('')
    setFilters(EMPTY_FILTERS)
    load(1, EMPTY_FILTERS, '')
  }

  const pages = Math.max(1, Math.ceil(total / limit))

  return <div className="content-stack events-workbench">
    <div className="page-head page-head--compact">
      <div>
        <span className="eyebrow">{t('events.eyebrow')}</span>
        <h1>{t('events.title')}</h1>
        <p>{t('events.subtitle')}</p>
      </div>
      <div className="event-head-actions">
        <div className="event-view-toggle" aria-label={t('events.viewMode')}>
          <button className={viewMode === 'table' ? 'is-active' : ''} onClick={() => setViewMode('table')}><List size={15}/><span>{t('events.tableView')}</span></button>
          <button className={viewMode === 'timeline' ? 'is-active' : ''} onClick={() => setViewMode('timeline')}><Clock3 size={15}/><span>{t('events.timelineView')}</span></button>
        </div>
        <div className="event-count-badge"><span>{t('events.total')}</span><strong>{formatNumber(total)}</strong></div>
      </div>
    </div>

    {error && <div className="alert alert--error">{error}</div>}

    <section className="panel panel--table">
      <div className="event-filter-panel">
        <div className="event-filter-unified-head">
          <div className="event-category-tabs event-category-tabs--inline">
            {QUICK_CATEGORIES.map(category => <button key={category || 'ALL'} className={(filters.category || '') === category ? 'event-category-tab is-active' : 'event-category-tab'} onClick={() => chooseCategory(category)}>
              <EventIcon eventType="" category={category} size={14}/>
              <span>{category ? categoryName(category) : t('events.allActivity')}</span>
            </button>)}
          </div>
          <div className="event-active-filter-count"><Filter size={14}/><span>{t('events.activeFilters')}</span><strong>{formatNumber(activeFilterCount)}</strong></div>
        </div>
        <div className="event-search-line">
          <div className="search-box"><Search size={17}/><input value={query} onChange={e => setQuery(e.target.value)} onKeyDown={e => e.key === 'Enter' && load(1)} placeholder={t('events.searchPlaceholder')}/></div>
          <div className="filter-label"><Filter size={15}/><span>{t('events.filters')}</span></div>
        </div>
        <div className="event-filter-grid">
          <label><span>{t('events.device')}</span><select value={filters.deviceId} onChange={e => updateFilter('deviceId', e.target.value)}><option value="">{t('events.allDevices')}</option>{options.devices.map(v => <option key={v.id} value={v.id}>{v.name}</option>)}</select></label>
          <label><span>{t('events.source')}</span><select value={filters.sourceId} onChange={e => updateFilter('sourceId', e.target.value)}><option value="">{t('events.allSources')}</option>{visibleSources.map(v => <option key={v.id} value={v.id}>{v.name} · {t(`sourceType.${v.source_type}`)}</option>)}</select></label>
          <label><span>{t('events.severity')}</span><select value={filters.severity} onChange={e => updateFilter('severity', e.target.value)}><option value="">{t('events.allSeverities')}</option>{['INFO','LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select></label>
          <label><span>{t('events.category')}</span><select value={filters.category} onChange={e => updateFilter('category', e.target.value)}><option value="">{t('events.allCategories')}</option>{options.categories.map(v => <option key={v} value={v}>{categoryName(v)}</option>)}</select></label>
          <label><span>{t('events.type')}</span><select value={filters.eventType} onChange={e => updateFilter('eventType', e.target.value)}><option value="">{t('events.allTypes')}</option>{options.event_types.map(v => <option key={v} value={v}>{eventTypeName(v)}</option>)}</select></label>
          <label><span>{t('events.user')}</span><input value={filters.username} onChange={e => updateFilter('username', e.target.value)} placeholder={t('events.usernamePlaceholder')}/></label>
          <label><span>{t('events.integrity')}</span><select value={filters.verificationStatus} onChange={e => updateFilter('verificationStatus', e.target.value)}><option value="">{t('events.allIntegrityStates')}</option>{['VALID','UNVERIFIED','INVALID','MISSING'].map(v => <option key={v} value={v}>{t(`status.${v}`)}</option>)}</select></label>
          <label><span>{t('events.from')}</span><input type="datetime-local" value={filters.start} onChange={e => updateFilter('start', e.target.value)}/></label>
          <label><span>{t('events.to')}</span><input type="datetime-local" value={filters.end} onChange={e => updateFilter('end', e.target.value)}/></label>
        </div>
        <div className="event-filter-actions">
          <button className="secondary-button" onClick={resetFilters}><RotateCcw size={15}/>{t('events.reset')}</button>
          <button className="primary-button" onClick={() => load(1)} disabled={loading}>{loading ? t('events.loading') : t('common.apply')}</button>
        </div>
      </div>

      {viewMode === 'table'
        ? <EventTable items={items} loading={loading} openDetail={openDetail} t={t} eventTypeName={eventTypeName} categoryName={categoryName} formatDate={formatDate}/>
        : <EventTimeline items={items} loading={loading} openDetail={openDetail} t={t} eventTypeName={eventTypeName} categoryName={categoryName} formatDate={formatDate}/>
      }

      <div className="pagination"><span>{t('events.page')} {page} / {pages}</span><div><button className="icon-button" disabled={page <= 1 || loading} onClick={() => load(page-1)}>{isRTL ? <ChevronRight size={17}/> : <ChevronLeft size={17}/>}</button><button className="icon-button" disabled={page >= pages || loading} onClick={() => load(page+1)}>{isRTL ? <ChevronLeft size={17}/> : <ChevronRight size={17}/>}</button></div></div>
    </section>

    {detail && <EventDetailDrawer detail={detail} detailTab={detailTab} setDetailTab={setDetailTab} close={() => setDetail(null)} refreshDetail={() => openDetail(detail.id)} refreshList={() => load(page)} t={t} eventTypeName={eventTypeName} categoryName={categoryName} formatDate={formatDate}/>} 
  </div>
}

function EventTable({ items, loading, openDetail, t, eventTypeName, categoryName, formatDate }) {
  return <div className="data-table-wrap"><table className="data-table events-table"><thead><tr><th>{t('events.time')}</th><th>{t('events.severity')}</th><th>{t('events.type')}</th><th>{t('events.deviceConnector')}</th><th>{t('events.user')}</th><th>{t('events.activityTarget')}</th><th>{t('events.integrity')}</th></tr></thead><tbody>
    {items.map(item => <tr key={item.id} className="click-row" onClick={() => openDetail(item.id)}>
      <td>{formatDate(item.original_timestamp || item.received_timestamp)}</td>
      <td><span className={`severity-pill severity-pill--${item.severity.toLowerCase()}`}>{t(`severity.${item.severity}`)}</span></td>
      <td><div className="event-type-cell"><span className={`event-kind-icon event-kind-icon--${eventTone(item.display_event_type || item.event_type, item.category)}`}><EventIcon eventType={item.display_event_type || item.event_type} category={item.category} size={15}/></span><div><strong className="event-type">{eventTypeName(item.display_event_type || item.event_type)}</strong><small className="table-sub">{item.source_event_id && item.source_event_id !== 'FSWATCH' ? `Windows ${item.source_event_id} · ` : ''}{categoryName(item.category)}</small>{item.evidence_strength === 'SUPPLEMENTAL' && <small className="supplemental-tag">{t('events.supplemental')}</small>}</div></div></td>
      <td><strong>{item.collector_name}</strong><small className="table-sub">{item.source_name}</small></td>
      <td>{item.username || '—'}</td>
      <td><span className="mono-inline event-target-text">{item.activity_target || item.source_ip || '—'}{!item.activity_target && item.destination_ip ? ` → ${item.destination_ip}` : ''}</span></td>
      <td><span className={`health-pill health-pill--${(item.verification_status || 'UNVERIFIED').toLowerCase()}`}><ShieldCheck size={13}/>{t(`status.${item.verification_status || 'UNVERIFIED'}`)}</span></td>
    </tr>)}
    {!items.length && <tr><td colSpan="7" className="empty-row">{loading ? t('events.loading') : t('events.empty')}</td></tr>}
  </tbody></table></div>
}

function EventTimeline({ items, loading, openDetail, t, eventTypeName, categoryName, formatDate }) {
  if (!items.length) return <div className="event-timeline-empty">{loading ? t('events.loading') : t('events.empty')}</div>
  return <div className="event-timeline">
    {items.map(item => {
      const code = item.display_event_type || item.event_type
      return <button key={item.id} className="timeline-event" onClick={() => openDetail(item.id)}>
        <div className="timeline-time"><strong>{formatDate(item.original_timestamp || item.received_timestamp, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</strong><small>{formatDate(item.original_timestamp || item.received_timestamp, { year: 'numeric', month: 'short', day: '2-digit' })}</small></div>
        <div className="timeline-rail"><span className={`timeline-marker timeline-marker--${eventTone(code, item.category)}`}><EventIcon eventType={code} category={item.category} size={15}/></span></div>
        <div className="timeline-card">
          <div className="timeline-card-head"><div><strong>{eventTypeName(code)}</strong><span>{categoryName(item.category)}</span></div><span className={`severity-pill severity-pill--${item.severity.toLowerCase()}`}>{t(`severity.${item.severity}`)}</span></div>
          <p>{item.activity_target || item.username || item.hostname || '—'}</p>
          <div className="timeline-meta"><span>{item.collector_name}</span><span>{item.username || t('events.unknownActor')}</span><span>#{item.sequence_number ?? '—'}</span><span className={`timeline-integrity timeline-integrity--${(item.verification_status || 'UNVERIFIED').toLowerCase()}`}><ShieldCheck size={12}/>{t(`status.${item.verification_status || 'UNVERIFIED'}`)}</span></div>
        </div>
      </button>
    })}
  </div>
}

function EventDetailDrawer({ detail, detailTab, setDetailTab, close, refreshDetail, refreshList, t, eventTypeName, categoryName, formatDate }) {
  const { hasPermission } = useAuth()
  const code = detail.display_event_type || detail.event_type
  const data = detail.normalized_data || {}
  const facts = domainFacts(detail, data, t)
  const summary = eventSummary(detail, data, t, eventTypeName)
  const [cases, setCases] = useState([])
  const [selectedCase, setSelectedCase] = useState('')
  const [actionBusy, setActionBusy] = useState(false)
  const [actionMessage, setActionMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const canVerify = hasPermission('integrity.verify')
  const canAddToCase = hasPermission('cases.update')

  useEffect(() => {
    if (!canAddToCase) return
    api.get('/cases', { params: { limit: 100 } }).then(({data: response}) => setCases((response.items || []).filter(item => !['CLOSED','ARCHIVED'].includes(item.status)))).catch(() => {})
  }, [canAddToCase])

  async function verifyEvidence() {
    setActionBusy(true); setActionError(''); setActionMessage('')
    try {
      const { data: result } = await api.post(`/integrity/events/${detail.id}/verify`)
      setActionMessage(result.valid ? t('events.verifySuccess') : t('events.verifyFailed'))
      await refreshDetail()
      await refreshList()
    } catch (e) { setActionError(parseApiError(e,t).message) }
    finally { setActionBusy(false) }
  }

  async function addToCase() {
    if (!selectedCase) return
    setActionBusy(true); setActionError(''); setActionMessage('')
    try {
      await api.post(`/cases/${selectedCase}/events`, { event_id: detail.id, relevance: detail.severity === 'CRITICAL' ? 'CRITICAL' : detail.severity === 'HIGH' ? 'HIGH' : 'MEDIUM', notes: null })
      setActionMessage(t('events.addedToCase'))
      setSelectedCase('')
    } catch (e) { setActionError(parseApiError(e,t).message) }
    finally { setActionBusy(false) }
  }

  return <div className="detail-drawer">
    <button className="detail-backdrop" onClick={close}/>
    <aside className="detail-panel event-detail-panel">
      <div className="detail-head event-detail-head">
        <div className="event-detail-title">
          <span className={`event-kind-icon event-kind-icon--${eventTone(code, detail.category)}`}><EventIcon eventType={code} category={detail.category} size={18}/></span>
          <div><span className="eyebrow">{t('events.detailEyebrow')}</span><h3>{eventTypeName(code)}</h3><small>{detail.event_uuid}</small></div>
        </div>
        <button className="icon-button" onClick={close}><X size={18}/></button>
      </div>

      <div className="detail-tabs">
        <button className={detailTab === 'summary' ? 'is-active' : ''} onClick={() => setDetailTab('summary')}>{t('events.summaryTab')}</button>
        <button className={detailTab === 'raw' ? 'is-active' : ''} onClick={() => setDetailTab('raw')}>{t('events.rawTab')}</button>
        <button className={detailTab === 'integrity' ? 'is-active' : ''} onClick={() => setDetailTab('integrity')}>{t('events.integrityTab')}</button>
      </div>

      <div className="event-evidence-actions">
        {canVerify && <button className="secondary-button" disabled={actionBusy} onClick={verifyEvidence}><CheckCircle2 size={15}/>{t('events.verifyEvidence')}</button>}
        {canAddToCase && <div className="event-case-linker"><BriefcaseBusiness size={15}/><select value={selectedCase} onChange={e => setSelectedCase(e.target.value)}><option value="">{t('events.selectCase')}</option>
{cases.map(item => (
  <option key={item.id} value={item.id}>
    {item.title}
  </option>
))}        
        </select><button className="secondary-button" disabled={actionBusy || !selectedCase} onClick={addToCase}>{t('events.addToCase')}</button></div>}
      </div>
      {actionMessage && <div className="alert alert--success compact-alert">{actionMessage}</div>}
      {actionError && <div className="alert alert--error compact-alert">{actionError}</div>}

      <div className="detail-scroll">
        {detailTab === 'summary' && <>
          <section className="event-summary-card">
            <div className="event-summary-top"><div><span>{t('events.whatHappened')}</span><strong>{summary}</strong></div><span className={`severity-pill severity-pill--${detail.severity.toLowerCase()}`}>{t(`severity.${detail.severity}`)}</span></div>
            <div className="event-summary-meta"><span><Clock3 size={13}/>{formatDate(detail.original_timestamp || detail.received_timestamp)}</span><span>{categoryName(detail.category)}</span><span>{detail.collector_name}</span></div>
          </section>

          {detail.evidence_strength === 'SUPPLEMENTAL' && <div className="observation-note"><strong>{t('events.supplementalTitle')}</strong><span>{t('events.fileObservationNote')}</span></div>}

          <section className="detail-section-block">
            <div className="detail-section-title"><span>{t('events.investigationFacts')}</span><small>{t('events.investigationFactsHint')}</small></div>
            <div className="detail-grid detail-grid--facts">
              {facts.map(fact => <Info key={`${fact.label}-${String(fact.value)}`} label={fact.label} value={fact.value}/>) }
            </div>
          </section>

          <section className="detail-section-block">
            <div className="detail-section-title"><span>{t('events.provenance')}</span><small>{t('events.provenanceHint')}</small></div>
            <div className="detail-grid">
              <Info label={t('events.deviceConnector')} value={`${detail.collector_name} · ${detail.collector_type}`}/>
              <Info label={t('events.source')} value={`${detail.source_name} · ${detail.source_type}`}/>
              <Info label={t('events.sequence')} value={detail.sequence_number}/>
              <Info label={t('events.sourceEventId')} value={detail.source_event_id || '—'}/>
              <Info label={t('events.sensor')} value={data.sensor || detail.parser_name || '—'}/>
              <Info label={t('events.evidenceStrength')} value={data.forensic_strength || detail.evidence_strength || '—'}/>
              <Info label={t('events.actorProven')} value={data.actor_proven === true ? t('common.yes') : data.actor_proven === false ? t('common.no') : '—'}/>
              <Info label={t('events.parser')} value={[detail.parser_name, detail.parser_version].filter(Boolean).join(' · ') || '—'}/>
              <Info label={t('events.original')} value={formatDate(detail.original_timestamp || detail.received_timestamp)}/>
              <Info label={t('events.received')} value={formatDate(detail.received_timestamp)}/>
            </div>
          </section>
        </>}

        {detailTab === 'raw' && <>
          <section className="evidence-section"><span>{t('events.normalized')}</span><pre>{JSON.stringify(detail.normalized_data || {}, null, 2)}</pre></section>
          <section className="evidence-section"><span>{t('events.raw')}</span><pre>{detail.raw_event}</pre></section>
        </>}

        {detailTab === 'integrity' && <>
          <section className={`integrity-state-card integrity-state-card--${(detail.verification_status || 'UNVERIFIED').toLowerCase()}`}>
            <ShieldCheck size={19}/><div><span>{t('events.integrityState')}</span><strong>{t(`status.${detail.verification_status || 'UNVERIFIED'}`)}</strong><small>{detail.stream_name} · #{detail.sequence_number ?? '—'}</small></div>
          </section>
          <section className="hash-stack"><Hash label={t('events.eventHash')} value={detail.event_hash}/><Hash label={t('events.previousHash')} value={detail.previous_hash || t('events.genesis')}/><Hash label={t('events.chainHash')} value={detail.chain_hash}/></section>
          <div className="detail-grid detail-grid--integrity"><Info label={t('events.hashAlgorithm')} value={detail.hash_algorithm || '—'}/><Info label={t('events.lastVerified')} value={detail.last_verified_at ? formatDate(detail.last_verified_at) : t('events.notVerifiedYet')}/><Info label={t('events.streamUuid')} value={detail.stream_uuid}/><Info label={t('events.ingestionStatus')} value={detail.ingestion_status || '—'}/></div>
        </>}
      </div>
    </aside>
  </div>
}

function eventSummary(detail, data, t, eventTypeName) {
  const code = detail.display_event_type || detail.event_type
  if (code === 'FILE_RENAMED') return data.display_change || `${data.old_name || data.old_path || '—'} → ${data.new_name || data.new_path || detail.activity_target || '—'}`
  if (code.startsWith('FILE_')) return data.path || data.new_path || detail.activity_target || data.file_name || eventTypeName(code)
  if (code === 'NETWORK_CONNECTED') return [data.ssid, data.adapter_name, data.ipv4].filter(Boolean).join(' · ') || detail.activity_target || t('events.networkConnectedSummary')
  if (code === 'NETWORK_DISCONNECTED') return [data.ssid, data.adapter_name, data.old_ipv4].filter(Boolean).join(' · ') || detail.activity_target || t('events.networkDisconnectedSummary')
  if (code === 'NETWORK_CHANGED' || code === 'IP_CHANGED') {
    const before = data.old_ipv4 || data.old_ssid
    const after = data.new_ipv4 || data.new_ssid
    return before || after ? `${before || '—'} → ${after || '—'}` : detail.activity_target || eventTypeName(code)
  }
  if (code.includes('LOGON') || code.includes('UNLOCK') || code === 'USER_LOGOFF') return [detail.username || data.username, data.workstation || detail.hostname, data.ip_address].filter(Boolean).join(' · ') || eventTypeName(code)
  return detail.activity_target || detail.process_name || eventTypeName(code)
}

function domainFacts(detail, data, t) {
  const code = detail.display_event_type || detail.event_type
  const facts = []
  const add = (label, value) => { if (value !== undefined && value !== null && value !== '') facts.push({ label, value }) }

  if (code.startsWith('FILE_')) {
    add(t('events.fileName'), data.file_name || data.new_name)
    add(t('events.path'), data.path || data.new_path || detail.activity_target)
    if (code === 'FILE_RENAMED') {
      add(t('events.oldName'), data.old_name)
      add(t('events.oldPath'), data.old_path)
      add(t('events.newName'), data.new_name)
      add(t('events.newPath'), data.new_path)
    }
    add(t('events.objectKind'), data.object_kind)
    add(t('events.user'), detail.username || data.username)
    add(t('events.process'), detail.process_name)
  } else if (code.startsWith('NETWORK_') || code === 'IP_CHANGED') {
    add(t('events.ssid'), data.ssid || data.new_ssid || data.old_ssid)
    add(t('events.adapter'), data.adapter_name)
    add(t('events.ipAddress'), data.ipv4 || data.new_ipv4 || detail.source_ip)
    add(t('events.oldIp'), data.old_ipv4)
    add(t('events.newIp'), data.new_ipv4)
    add(t('events.gateway'), data.gateway)
    add(t('events.macAddress'), data.mac_address)
  } else if (code.includes('LOGON') || code.includes('UNLOCK') || code === 'USER_LOGOFF') {
    add(t('events.user'), detail.username || data.username)
    add(t('events.domain'), data.domain)
    add(t('events.logonType'), data.logon_type)
    add(t('events.workstation'), data.workstation || detail.hostname)
    add(t('events.ipAddress'), data.ip_address || detail.source_ip)
    add(t('events.authPackage'), data.authentication_package)
    add(t('events.sessionId'), detail.session_id || data.logon_id)
    add(t('events.statusCode'), data.status)
  } else {
    add(t('events.action'), detail.action)
    add(t('events.user'), detail.username)
    add(t('events.process'), detail.process_name)
    add(t('events.target'), detail.activity_target)
    add(t('events.sourceIp'), detail.source_ip)
    add(t('events.destinationIp'), detail.destination_ip)
  }

  if (!facts.length) {
    add(t('events.target'), detail.activity_target || '—')
    add(t('events.user'), detail.username || '—')
  }
  return facts
}

function eventTone(eventType = '', category = '') {
  const code = String(eventType || '')
  if (code.startsWith('FILE_') || category === 'FILE_SYSTEM') return 'file'
  if (code.includes('LOGON') || code.includes('UNLOCK') || code === 'USER_LOGOFF' || category === 'AUTHENTICATION') return 'auth'
  if (code.startsWith('NETWORK_') || code === 'IP_CHANGED' || category === 'NETWORK') return 'network'
  if (category === 'COLLECTOR_HEALTH') return 'health'
  return 'generic'
}

function EventIcon({ eventType = '', category = '', size = 16 }) {
  const code = String(eventType || '')
  if (code === 'FILE_RENAMED') return <ArrowLeftRight size={size}/>
  if (code.startsWith('FILE_') || category === 'FILE_SYSTEM') return code === 'FILE_OPENED' ? <Eye size={size}/> : <FileText size={size}/>
  if (code.includes('FAILED')) return <UserRoundX size={size}/>
  if (code.includes('UNLOCK')) return <UnlockKeyhole size={size}/>
  if (code === 'USER_LOGOFF') return <LogOut size={size}/>
  if (code.includes('LOGON') || category === 'AUTHENTICATION') return <LogIn size={size}/>
  if (code === 'NETWORK_DISCONNECTED') return <WifiOff size={size}/>
  if (code === 'NETWORK_CONNECTED') return <Wifi size={size}/>
  if (code.startsWith('NETWORK_') || code === 'IP_CHANGED' || category === 'NETWORK') return <Network size={size}/>
  return <Activity size={size}/>
}

function Info({ label, value }) { return <div className="detail-info"><span>{label}</span><strong>{value ?? '—'}</strong></div> }
function Hash({ label, value }) { return <div className="hash-row"><span>{label}</span><code>{value || '—'}</code></div> }
