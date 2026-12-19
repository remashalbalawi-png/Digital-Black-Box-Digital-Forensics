import {
  BookOpenCheck,
  BriefcaseBusiness,
  ChevronLeft,
  ChevronRight,
  FileText,
  Link2,
  MessageSquareText,
  Pencil,
  Plus,
  RefreshCcw,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useAuth } from '../context/AuthContext'
import { useLanguage } from '../context/LanguageContext'

const EMPTY_FORM = { title: '', description: '', priority: 'MEDIUM', assigned_to: '' }
const EMPTY_SUMMARY = { total: 0, active: 0, critical: 0, linked_evidence: 0 }

export default function CasesPage() {
  const { t, formatDate, formatNumber, eventTypeName, categoryName, isRTL } = useLanguage()
  const { hasPermission } = useAuth()
  const canCreate = hasPermission('cases.create')
  const canUpdate = hasPermission('cases.update')
  const [items, setItems] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const limit = 30
  const [summary, setSummary] = useState(EMPTY_SUMMARY)
  const [assignees, setAssignees] = useState([])
  const [detail, setDetail] = useState(null)
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [priorityFilter, setPriorityFilter] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [showEdit, setShowEdit] = useState(false)
  const [form, setForm] = useState(EMPTY_FORM)
  const [editForm, setEditForm] = useState(EMPTY_FORM)
  const [saving, setSaving] = useState(false)
  const [noteText, setNoteText] = useState('')
  const [noteType, setNoteType] = useState('GENERAL')
  const [activeTab, setActiveTab] = useState('timeline')

  const pages = Math.max(1, Math.ceil(total / limit))

  async function load(nextPage = page) {
    setLoading(true); setError('')
    try {
      const params = { page: nextPage, limit }
      if (query.trim()) params.q = query.trim()
      if (statusFilter) params.status = statusFilter
      if (priorityFilter) params.priority = priorityFilter
      const [{ data }, { data: stats }] = await Promise.all([
        api.get('/cases', { params }),
        api.get('/cases/summary'),
      ])
      setItems(data.items || [])
      setTotal(data.total || 0)
      setPage(data.page || nextPage)
      setSummary(stats || EMPTY_SUMMARY)
      if (detail && !(data.items || []).some(item => item.id === detail.id)) setDetail(null)
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setLoading(false) }
  }

  async function loadAssignees() {
    try {
      const { data } = await api.get('/cases/assignees')
      setAssignees(data || [])
    } catch {
      setAssignees([])
    }
  }

  async function openCase(id) {
    setError(''); setNotice('')
    try { const { data } = await api.get(`/cases/${id}`); setDetail(data) }
    catch (e) { setError(parseApiError(e, t).message) }
  }

  useEffect(() => { load(1); loadAssignees() }, [])

  async function createCase(e) {
    e.preventDefault(); setSaving(true); setError(''); setNotice('')
    try {
      const payload = {
        title: form.title.trim(),
        description: form.description.trim() || null,
        priority: form.priority,
        assigned_to: form.assigned_to ? Number(form.assigned_to) : null,
      }
      const { data } = await api.post('/cases', payload)
      setShowCreate(false); setForm(EMPTY_FORM); await load(1); await openCase(data.id)
      setNotice(t('cases.createdSuccess'))
    } catch (e2) { setError(parseApiError(e2, t).message) }
    finally { setSaving(false) }
  }

  function openEdit() {
    if (!detail) return
    setEditForm({
      title: detail.title || '',
      description: detail.description || '',
      priority: detail.priority || 'MEDIUM',
      assigned_to: detail.assigned_to ? String(detail.assigned_to) : '',
    })
    setShowEdit(true)
  }

  async function saveEdit(e) {
    e.preventDefault()
    if (!detail || !canUpdate) return
    setSaving(true); setError(''); setNotice('')
    try {
      await api.patch(`/cases/${detail.id}`, {
        title: editForm.title.trim(),
        description: editForm.description.trim() || null,
        priority: editForm.priority,
        assigned_to: editForm.assigned_to ? Number(editForm.assigned_to) : null,
      })
      setShowEdit(false)
      await load(page); await openCase(detail.id)
      setNotice(t('cases.updatedSuccess'))
    } catch (e2) { setError(parseApiError(e2, t).message) }
    finally { setSaving(false) }
  }

  async function updateCase(changes) {
    if (!detail || !canUpdate) return
    setSaving(true); setError(''); setNotice('')
    try {
      await api.patch(`/cases/${detail.id}`, changes)
      await load(page); await openCase(detail.id)
      setNotice(t('cases.updatedSuccess'))
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  async function addNote(e) {
    e.preventDefault()
    if (!noteText.trim() || !detail) return
    setSaving(true); setError(''); setNotice('')
    try {
      await api.post(`/cases/${detail.id}/notes`, { note_type: noteType, content: noteText.trim(), is_pinned: false })
      setNoteText(''); setNoteType('GENERAL'); await openCase(detail.id); await load(page)
      setNotice(t('cases.noteAdded'))
    } catch (e2) { setError(parseApiError(e2, t).message) }
    finally { setSaving(false) }
  }

  async function removeEvent(eventId) {
    if (!detail || !canUpdate) return
    if (!window.confirm(t('cases.removeEventConfirm'))) return
    setSaving(true); setError(''); setNotice('')
    try {
      await api.delete(`/cases/${detail.id}/events/${eventId}`)
      await openCase(detail.id); await load(page)
      setNotice(t('cases.eventRemoved'))
    } catch (e) { setError(parseApiError(e, t).message) }
    finally { setSaving(false) }
  }

  function applyFilters() { load(1) }

  return <div className="content-stack cases-workbench">
    <div className="page-head page-head--compact">
      <div><span className="eyebrow">{t('cases.eyebrow')}</span><h1>{t('cases.title')}</h1><p>{t('cases.subtitle')}</p></div>
      <div className="event-head-actions">
        <button className="secondary-button" onClick={() => load(page)}><RefreshCcw size={15}/>{t('common.refresh')}</button>
        {canCreate && <button className="primary-button" onClick={() => { setForm(EMPTY_FORM); setShowCreate(true) }}><Plus size={16}/>{t('cases.new')}</button>}
      </div>
    </div>

    {error && <div className="alert alert--error">{error}</div>}
    {notice && <div className="alert alert--success">{notice}</div>}

    <div className="case-stat-grid">
      <div className="case-stat-card"><BriefcaseBusiness size={17}/><span>{t('cases.total')}</span><strong>{formatNumber(summary.total)}</strong></div>
      <div className="case-stat-card"><BookOpenCheck size={17}/><span>{t('cases.open')}</span><strong>{formatNumber(summary.active)}</strong></div>
      <div className="case-stat-card"><ShieldCheck size={17}/><span>{t('cases.critical')}</span><strong>{formatNumber(summary.critical)}</strong></div>
      <div className="case-stat-card"><Link2 size={17}/><span>{t('cases.linkedEvidence')}</span><strong>{formatNumber(summary.linked_evidence)}</strong></div>
    </div>

    <section className="panel case-filter-panel">
      <div className="search-box"><Search size={17}/><input value={query} onChange={e => setQuery(e.target.value)} onKeyDown={e => e.key === 'Enter' && applyFilters()} placeholder={t('cases.searchPlaceholder')}/></div>
      <label><span>{t('cases.status')}</span><select value={statusFilter} onChange={e => setStatusFilter(e.target.value)}><option value="">{t('cases.allStatuses')}</option>{['OPEN','IN_PROGRESS','UNDER_REVIEW','CLOSED','ARCHIVED'].map(v => <option key={v} value={v}>{t(`caseStatus.${v}`)}</option>)}</select></label>
      <label><span>{t('cases.priority')}</span><select value={priorityFilter} onChange={e => setPriorityFilter(e.target.value)}><option value="">{t('cases.allPriorities')}</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select></label>
      <button className="primary-button" onClick={applyFilters} disabled={loading}>{t('common.apply')}</button>
    </section>

    <div className="case-layout">
      <section className="panel case-list-panel">
        <div className="case-list-head"><strong>{t('cases.caseList')}</strong><span>{formatNumber(total)}</span></div>
        <div className="case-list-scroll">
          {items.map(item => <button key={item.id} className={`case-list-item ${detail?.id === item.id ? 'is-active' : ''}`} onClick={() => openCase(item.id)}>
            <div className="case-list-item__top"><strong>{item.case_number}</strong><span className={`severity-pill severity-pill--${item.priority.toLowerCase()}`}>{t(`severity.${item.priority}`)}</span></div>
            <h3>{item.title}</h3>
            <div className="case-list-item__meta"><span>{t(`caseStatus.${item.status}`)}</span><span>{item.event_count} {t('cases.events')}</span><span>{item.note_count} {t('cases.notes')}</span></div>
            <small>{formatDate(item.updated_at)}</small>
          </button>)}
          {!items.length && <div className="empty-state"><strong>{loading ? t('cases.loading') : t('cases.emptyTitle')}</strong><p>{t('cases.emptyText')}</p></div>}
        </div>
        <div className="pagination"><span>{t('events.page')} {page} / {pages}</span><div><button className="icon-button" disabled={page <= 1 || loading} onClick={() => load(page-1)}>{isRTL ? <ChevronRight size={17}/> : <ChevronLeft size={17}/>}</button><button className="icon-button" disabled={page >= pages || loading} onClick={() => load(page+1)}>{isRTL ? <ChevronLeft size={17}/> : <ChevronRight size={17}/>}</button></div></div>
      </section>

      <section className="panel case-detail-panel">
        {!detail ? <div className="empty-state case-empty-detail"><BriefcaseBusiness size={34}/><strong>{t('cases.selectCase')}</strong><p>{t('cases.selectCaseHint')}</p></div> : <>
          <div className="case-detail-head">
            <div><span className="eyebrow">{detail.case_number}</span><h2>{detail.title}</h2><p>{detail.description || t('cases.noDescription')}</p></div>
            <div className="case-detail-controls">
              {canUpdate && <button className="secondary-button" onClick={openEdit}><Pencil size={15}/>{t('cases.edit')}</button>}
              <select disabled={!canUpdate || saving} value={detail.status} onChange={e => updateCase({ status: e.target.value })}>{['OPEN','IN_PROGRESS','UNDER_REVIEW','CLOSED','ARCHIVED'].map(v => <option key={v} value={v}>{t(`caseStatus.${v}`)}</option>)}</select>
              <select disabled={!canUpdate || saving} value={detail.priority} onChange={e => updateCase({ priority: e.target.value })}>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select>
            </div>
          </div>
          <div className="case-meta-grid">
            <Info label={t('cases.creator')} value={detail.created_by_username}/><Info label={t('cases.assignee')} value={detail.assigned_to_username || '—'}/><Info label={t('cases.openedAt')} value={formatDate(detail.opened_at)}/><Info label={t('cases.closedAt')} value={detail.closed_at ? formatDate(detail.closed_at) : '—'}/>
          </div>
          <div className="detail-tabs case-tabs">
            <button className={activeTab === 'timeline' ? 'is-active' : ''} onClick={() => setActiveTab('timeline')}>{t('cases.timeline')}</button>
            <button className={activeTab === 'notes' ? 'is-active' : ''} onClick={() => setActiveTab('notes')}>{t('cases.notes')}</button>
            <button className={activeTab === 'custody' ? 'is-active' : ''} onClick={() => setActiveTab('custody')}>{t('cases.custody')}</button>
          </div>

          {activeTab === 'timeline' && <div className="case-timeline">
            {detail.events.slice().sort((a,b) => new Date(a.original_timestamp || a.received_timestamp) - new Date(b.original_timestamp || b.received_timestamp)).map(link => <article className="case-event-card" key={link.id}>
              <div className="case-event-marker"><FileText size={14}/></div>
              <div className="case-event-body"><div className="case-event-top"><strong>{eventTypeName(link.event_type)}</strong><span>{formatDate(link.original_timestamp || link.received_timestamp)}</span></div><p>{link.activity_target || link.hostname || '—'}</p><div className="case-event-meta"><span>{categoryName(link.category)}</span><span>{link.username || '—'}</span><span className={`health-pill health-pill--${(link.verification_status || 'UNVERIFIED').toLowerCase()}`}>{t(`status.${link.verification_status || 'UNVERIFIED'}`)}</span><span>{t('cases.relevance')}: {t(`severity.${link.relevance}`)}</span></div>{link.notes && <small>{link.notes}</small>}</div>
              {canUpdate && <button className="icon-button" title={t('cases.removeEvent')} onClick={() => removeEvent(link.event_id)}><Trash2 size={15}/></button>}
            </article>)}
            {!detail.events.length && <div className="empty-state"><strong>{t('cases.noEvents')}</strong><p>{t('cases.noEventsHint')}</p></div>}
          </div>}

          {activeTab === 'notes' && <div className="case-notes-wrap">
            {canUpdate && <form className="case-note-form" onSubmit={addNote}><select value={noteType} onChange={e => setNoteType(e.target.value)}>{['GENERAL','FINDING','HYPOTHESIS','IOC','CONCLUSION'].map(v => <option key={v} value={v}>{t(`noteType.${v}`)}</option>)}</select><textarea value={noteText} onChange={e => setNoteText(e.target.value)} placeholder={t('cases.notePlaceholder')}/><button className="primary-button" disabled={saving || !noteText.trim()}><MessageSquareText size={15}/>{t('cases.addNote')}</button></form>}
            <div className="case-note-list">{detail.notes.map(note => <article key={note.id}><div><strong>{t(`noteType.${note.note_type}`)}</strong><span>{note.username} · {formatDate(note.created_at)}</span></div><p>{note.content}</p></article>)}{!detail.notes.length && <div className="empty-state"><strong>{t('cases.noNotes')}</strong></div>}</div>
          </div>}

          {activeTab === 'custody' && <div className="case-custody-list">{detail.custody.map(row => <article key={row.id}><span className="custody-icon"><ShieldCheck size={15}/></span><div><strong>{t(`custody.${row.action_type}`)}</strong><small>{row.performed_by_username || '—'} · {formatDate(row.action_timestamp)}</small>{row.reason && <p>{row.reason}</p>}<code>{row.record_hash || '—'}</code></div></article>)}{!detail.custody.length && <div className="empty-state"><strong>{t('cases.noCustody')}</strong></div>}</div>}
        </>}
      </section>
    </div>

    {showCreate && <div className="modal-backdrop" onMouseDown={() => setShowCreate(false)}><div className="modal modal--wide" onMouseDown={e => e.stopPropagation()}>
      <div className="modal__head"><div><span className="eyebrow">{t('cases.createEyebrow')}</span><h3>{t('cases.createTitle')}</h3></div><button className="icon-button" onClick={() => setShowCreate(false)}><X size={18}/></button></div>
      <form className="form-grid" onSubmit={createCase}>
        <div className="stage5-help span-2">{t('cases.createHelp')}</div>
        <label className="form-field span-2"><span className="form-label">{t('cases.caseTitle')}</span><input autoFocus required minLength={3} value={form.title} onChange={e => setForm(v => ({...v,title:e.target.value}))}/></label>
        <label className="form-field span-2"><span className="form-label">{t('cases.description')}</span><textarea value={form.description} onChange={e => setForm(v => ({...v,description:e.target.value}))}/></label>
        <label className="form-field"><span className="form-label">{t('cases.priority')}</span><select value={form.priority} onChange={e => setForm(v => ({...v,priority:e.target.value}))}>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select></label>
        <label className="form-field"><span className="form-label">{t('cases.assignee')}</span><select value={form.assigned_to} onChange={e => setForm(v => ({...v,assigned_to:e.target.value}))}><option value="">{t('cases.unassigned')}</option>{assignees.map(v => <option key={v.id} value={v.id}>{v.full_name || v.username} · {v.username}</option>)}</select></label>
        <div className="modal__actions span-2"><button type="button" className="secondary-button" onClick={() => setShowCreate(false)}>{t('common.cancel')}</button><button className="primary-button" disabled={saving}>{saving ? t('cases.saving') : t('cases.create')}</button></div>
      </form>
    </div></div>}

    {showEdit && detail && <div className="modal-backdrop" onMouseDown={() => setShowEdit(false)}><div className="modal modal--wide" onMouseDown={e => e.stopPropagation()}>
      <div className="modal__head"><div><span className="eyebrow">{detail.case_number}</span><h3>{t('cases.editTitle')}</h3></div><button className="icon-button" onClick={() => setShowEdit(false)}><X size={18}/></button></div>
      <form className="form-grid" onSubmit={saveEdit}>
        <label className="form-field span-2"><span className="form-label">{t('cases.caseTitle')}</span><input required minLength={3} value={editForm.title} onChange={e => setEditForm(v => ({...v,title:e.target.value}))}/></label>
        <label className="form-field span-2"><span className="form-label">{t('cases.description')}</span><textarea value={editForm.description} onChange={e => setEditForm(v => ({...v,description:e.target.value}))}/></label>
        <label className="form-field"><span className="form-label">{t('cases.priority')}</span><select value={editForm.priority} onChange={e => setEditForm(v => ({...v,priority:e.target.value}))}>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v => <option key={v} value={v}>{t(`severity.${v}`)}</option>)}</select></label>
        <label className="form-field"><span className="form-label">{t('cases.assignee')}</span><select value={editForm.assigned_to} onChange={e => setEditForm(v => ({...v,assigned_to:e.target.value}))}><option value="">{t('cases.unassigned')}</option>{assignees.map(v => <option key={v.id} value={v.id}>{v.full_name || v.username} · {v.username}</option>)}</select></label>
        <div className="modal__actions span-2"><button type="button" className="secondary-button" onClick={() => setShowEdit(false)}>{t('common.cancel')}</button><button className="primary-button" disabled={saving}>{saving ? t('cases.saving') : t('cases.saveChanges')}</button></div>
      </form>
    </div></div>}
  </div>
}

function Info({ label, value }) { return <div className="detail-info"><span>{label}</span><strong>{value ?? '—'}</strong></div> }
