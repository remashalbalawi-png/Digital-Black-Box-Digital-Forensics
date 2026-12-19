import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Database,
  FileText,
  Fingerprint,
  LogIn,
  RadioTower,
  Search,
  ShieldCheck,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useLanguage } from '../context/LanguageContext'

const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const categoryOrder = ['FILE_SYSTEM', 'AUTHENTICATION', 'PROCESS', 'IDENTITY', 'REGISTRY', 'NETWORK', 'COLLECTOR_HEALTH', 'GENERAL']

function Donut({ values }) {
  const actualTotal = values.reduce((sum, item) => sum + Number(item.value || 0), 0)
  const safeTotal = Math.max(1, actualTotal)
  let cursor = 0
  const stops = values.map((item) => {
    const start = cursor
    cursor += (Number(item.value || 0) / safeTotal) * 100
    return `${item.color} ${start.toFixed(2)}% ${cursor.toFixed(2)}%`
  })
  const background = actualTotal > 0 ? `conic-gradient(${stops.join(',')})` : 'conic-gradient(#1a2232 0 100%)'
  return <div className="command-donut" style={{background}}>
    <div className="command-donut__hole"><strong>{actualTotal.toLocaleString()}</strong></div>
  </div>
}

export default function DashboardPage() {
  const { t, formatNumber, formatDate, eventTypeName, categoryName } = useLanguage()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    api.get('/dashboard/summary').then(r => setData(r.data)).catch(e => setError(parseApiError(e, t).message))
  }, [])

  const categories = useMemo(() => categoryOrder
    .map(key => ({key, value: Number(data?.events_by_category?.[key] || 0)}))
    .filter(item => item.value > 0), [data])
  const maxCategory = Math.max(1, ...categories.map(item => item.value))
  const activity = data?.activity_24h || []
  const maxActivity = Math.max(1, ...activity.map(item => Number(item.count || 0)))
  const maxHost = Math.max(1, ...(data?.top_hosts || []).map(item => Number(item.count || 0)))

  const severityValues = severityOrder.map(level => ({
    key: level,
    value: Number(data?.events_by_severity?.[level] || 0),
    color: level === 'CRITICAL' ? '#ef4444' : level === 'HIGH' ? '#f97316' : level === 'MEDIUM' ? '#eab308' : level === 'LOW' ? '#22c55e' : '#3b82f6',
  }))

  const fileCount = Number(data?.events_by_category?.FILE_SYSTEM || 0)
  const authCount = Number(data?.events_by_category?.AUTHENTICATION || 0)
  const processCount = Number(data?.events_by_category?.PROCESS || 0)
  const otherCount = Math.max(0, Number(data?.events_total || 0) - fileCount - authCount - processCount)
  const mixValues = [
    {key: 'FILE_SYSTEM', value: fileCount, color: '#3b82f6'},
    {key: 'AUTHENTICATION', value: authCount, color: '#14b8a6'},
    {key: 'PROCESS', value: processCount, color: '#8b5cf6'},
    {key: 'OTHER', value: otherCount, color: '#f59e0b'},
  ]

  const cards = [
    {key: 'events_total', label: t('dashboard.totalPreserved'), sub: t('dashboard.totalPreservedSub'), icon: Activity, tone: 'blue'},
    {key: 'critical_events', label: t('dashboard.critical'), sub: t('dashboard.criticalSub'), icon: AlertTriangle, tone: 'red'},
    {key: 'file_events', label: t('dashboard.fileEvents'), sub: t('dashboard.fileEventsSub'), icon: FileText, tone: 'cyan'},
    {key: 'authentication_events', label: t('dashboard.authentication'), sub: t('dashboard.authenticationSub'), icon: LogIn, tone: 'amber'},
    {key: 'collectors_online', label: t('dashboard.onlineCollectors'), sub: t('dashboard.onlineCollectorsSubShort'), icon: RadioTower, tone: 'green'},
  ]

  const integrityState = Number(data?.integrity_invalid || 0) > 0 ? t('dashboard.integrityAttention') : t('dashboard.integrityHealthy')
  const collectionState = data ? `${formatNumber(data.collectors_online)} / ${formatNumber(data.collectors_total)}` : '—'
  const sourcesState = data ? `${formatNumber(data.sources_active)} / ${formatNumber(data.sources_total)}` : '—'

  return <div className="command-dashboard">
    <section className="command-hero">
      <div className="command-hero__copy">
        <span className="command-kicker">{t('dashboard.commandKicker')}</span>
        <h1>{t('dashboard.commandTitle')}</h1>
        <p>{t('dashboard.commandSubtitle')}</p>
      </div>
      <div className="command-hero__actions">
        <Link className="command-action command-action--blue" to="/events"><Search size={14}/>{t('dashboard.investigate')}</Link>
        <Link className="command-action command-action--red" to="/integrity"><Fingerprint size={14}/>{t('dashboard.verify')}</Link>
        <Link className="command-action command-action--green" to="/collectors"><RadioTower size={14}/>{t('dashboard.collectorsAction')}</Link>
      </div>
    </section>

    {error && <div className="alert alert--error">{error}</div>}

    <section className="command-statebar">
      <div><span>{t('dashboard.collectionState')}</span><strong>{collectionState}</strong></div>
      <div><span>{t('dashboard.integrityState')}</span><strong className={Number(data?.integrity_invalid || 0) ? 'command-state--bad' : 'command-state--good'}>{data ? integrityState : '—'}</strong></div>
      <div><span>{t('dashboard.activeSources')}</span><strong>{sourcesState}</strong></div>
      <div><span>{t('dashboard.lastHour')}</span><strong>{data ? formatNumber(data.events_last_hour) : '—'}</strong></div>
    </section>

    <section className="command-metric-grid">
      {cards.map(({key, label, sub, icon: Icon, tone}) => <article className={`command-metric command-metric--${tone}`} key={key}>
        <div className="command-metric__icon"><Icon size={15}/></div>
        <div className="command-metric__body"><span>{label}</span><strong>{data ? formatNumber(data[key]) : '—'}</strong><small>{sub}</small></div>
      </article>)}
    </section>

    <section className="command-grid command-grid--wide-left">
      <article className="command-panel">
        <header className="command-panel__head"><h2>{t('dashboard.categoryActivity')}</h2><small>{t('dashboard.liveCounts')}</small></header>
        <div className="command-category-chart">
          {categories.map(({key, value}, index) => <div className={`command-category-row command-category-row--${index % 4}`} key={key}>
            <span>{categoryName(key)}</span>
            <div><i style={{width: `${Math.max(value ? 3 : 0, (value / maxCategory) * 100)}%`}}/></div>
            <strong>{formatNumber(value)}</strong>
          </div>)}
          {!categories.length && <div className="command-empty">{t('dashboard.noRecentEvents')}</div>}
        </div>
      </article>

      <article className="command-panel">
        <header className="command-panel__head"><h2>{t('dashboard.preservedMix')}</h2><small>{t('dashboard.eventMix')}</small></header>
        <div className="command-donut-wrap">
          <Donut values={mixValues}/>
          <div className="command-legend">
            {mixValues.map(item => <div key={item.key}><i style={{background:item.color}}/><span>{item.key === 'OTHER' ? t('dashboard.otherEvents') : categoryName(item.key)}</span><strong>{formatNumber(item.value)}</strong></div>)}
          </div>
        </div>
      </article>
    </section>

    <section className="command-grid command-grid--wide-left">
      <article className="command-panel">
        <header className="command-panel__head"><h2>{t('dashboard.eventsOverTime')}</h2><small>{t('dashboard.last24Hours')}</small></header>
        <div className="command-time-chart">
          <div className="command-time-chart__bars">
            {activity.map((item, index) => <div className="command-time-bar" key={`${item.label}-${index}`} title={`${item.label}: ${item.count}`}>
              <i style={{height: `${Math.max(item.count ? 3 : 0, (Number(item.count || 0) / maxActivity) * 100)}%`}}/>
              <span>{item.label}</span>
            </div>)}
          </div>
        </div>
      </article>

      <article className="command-panel">
        <header className="command-panel__head"><h2>{t('dashboard.severityBreakdown')}</h2><small>{t('dashboard.riskProfile')}</small></header>
        <div className="command-donut-wrap command-donut-wrap--severity">
          <Donut values={severityValues}/>
          <div className="command-legend command-legend--severity">
            {severityValues.map(item => <div key={item.key}><i style={{background:item.color}}/><span>{t(`severity.${item.key}`)}</span><strong>{formatNumber(item.value)}</strong></div>)}
          </div>
        </div>
      </article>
    </section>

    <section className="command-quick-grid">
      <Link to="/events" className="command-quick"><div className="command-quick__icon command-quick__icon--blue"><Search size={16}/></div><div><strong>{t('dashboard.quickInvestigate')}</strong><small>{t('dashboard.quickInvestigateSub')}</small></div><ArrowUpRight size={15}/></Link>
      <Link to="/integrity" className="command-quick"><div className="command-quick__icon command-quick__icon--red"><ShieldCheck size={16}/></div><div><strong>{t('dashboard.quickIntegrity')}</strong><small>{t('dashboard.quickIntegritySub')}</small></div><ArrowUpRight size={15}/></Link>
      <Link to="/collectors" className="command-quick"><div className="command-quick__icon command-quick__icon--amber"><RadioTower size={16}/></div><div><strong>{t('dashboard.quickCollectors')}</strong><small>{t('dashboard.quickCollectorsSub')}</small></div><ArrowUpRight size={15}/></Link>
    </section>

    <section className="command-panel">
      <header className="command-panel__head"><h2>{t('dashboard.topDevices')}</h2><small>{t('dashboard.rankByEvents')}</small></header>
      <div className="command-ranking">
        {(data?.top_hosts || []).map((host, index) => <div className="command-rank-row" key={`${host.hostname}-${index}`}>
          <span>{host.hostname || t('dashboard.unknownDevice')}</span>
          <div><i style={{width:`${Math.max(3, (Number(host.count || 0) / maxHost) * 100)}%`}}/></div>
          <strong>{formatNumber(host.count)}</strong>
        </div>)}
        {!data?.top_hosts?.length && <div className="command-empty">{t('dashboard.noDeviceActivity')}</div>}
      </div>
    </section>

    <section className="command-grid command-grid--recent">
      <article className="command-panel">
        <header className="command-panel__head"><h2>{t('dashboard.recentEvents')}</h2><Link to="/events">{t('dashboard.viewAll')}</Link></header>
        <div className="command-recent-list">
          {(data?.recent_events || []).map(event => <div className="command-recent-event" key={event.id}>
            <span className={`command-severity-dot command-severity-dot--${String(event.severity || 'INFO').toLowerCase()}`}/>
            <div><strong>{eventTypeName(event.event_type)}</strong><small>{event.hostname || t('dashboard.unknownDevice')} · {event.username || t('dashboard.systemActor')}</small></div>
            <div className="command-recent-event__meta"><b>{t(`severity.${event.severity || 'INFO'}`)}</b><time>{event.received_timestamp ? formatDate(event.received_timestamp, {hour:'2-digit', minute:'2-digit', second:'2-digit'}) : '—'}</time></div>
          </div>)}
          {!data?.recent_events?.length && <div className="command-empty">{t('dashboard.noRecentEvents')}</div>}
        </div>
      </article>

      <article className="command-panel">
        <header className="command-panel__head"><h2>{t('dashboard.recentSources')}</h2><Link to="/collectors">{t('dashboard.viewAll')}</Link></header>
        <div className="command-source-list">
          {(data?.recent_sources || []).map((source,index) => <div key={`${source.name}-${index}`}>
            <div className="command-source-icon"><Database size={14}/></div>
            <div><strong>{source.name}</strong><small>{source.source_type}</small></div>
            <time>{source.last_event_at ? formatDate(source.last_event_at, {month:'short', day:'numeric', hour:'2-digit', minute:'2-digit'}) : t('common.never')}</time>
          </div>)}
          {!data?.recent_sources?.length && <div className="command-empty">{t('dashboard.noSourceActivity')}</div>}
        </div>
      </article>
    </section>
  </div>
}
