import { CheckCircle2, RefreshCcw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useLanguage } from '../context/LanguageContext'
import { useAuth } from '../context/AuthContext'

export default function IntegrityPage() {
  const { t, formatDate, formatNumber } = useLanguage()
  const { hasPermission } = useAuth()
  const canVerify = hasPermission('integrity.verify')
  const [streams, setStreams] = useState([])
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(null)

  async function load(){ try { const {data}=await api.get('/integrity/streams'); setStreams(data) } catch(e){setError(parseApiError(e,t).message)} }
  useEffect(()=>{load()},[])

  async function verify(stream){
    setBusy(stream.id); setError(''); setResult(null)
    try { const {data}=await api.post(`/integrity/streams/${stream.id}/verify`); setResult({...data,name:stream.name}); await load() }
    catch(e){setError(parseApiError(e,t).message)} finally {setBusy(null)}
  }

  return <div className="content-stack">
    <div className="page-head page-head--compact"><div><span className="eyebrow">{t('integrity.eyebrow')}</span><h1>{t('integrity.title')}</h1><p>{t('integrity.subtitle')}</p></div><button className="secondary-button" onClick={load}><RefreshCcw size={16}/>{t('common.refresh')}</button></div>
    {error&&<div className="alert alert--error">{error}</div>}
    {result&&<div className={`verification-result ${result.valid?'verification-result--valid':'verification-result--invalid'}`}><div>{result.valid?<CheckCircle2 size={24}/>:<ShieldAlert size={24}/>}<span><strong>{result.valid?(result.history_complete?t('integrity.valid'):t('integrity.partial')):t('integrity.invalid')}</strong><small>{result.name} · {formatNumber(result.checked_records)} {t('integrity.records')} · {formatDate(result.verified_at)}</small>{result.valid&&!result.history_complete&&<small>{t('integrity.partialNote').replace('{sequence}',formatNumber(result.baseline_sequence))}</small>}</span></div>{!result.valid&&<div className="issue-list">{result.issues.slice(0,8).map((i,index)=><div key={index}><code>{i.code}</code><span>{i.message}</span></div>)}</div>}</div>}
    <div className="stream-grid">{streams.map(stream=><article className={`stream-card ${stream.invalid_records?'stream-card--broken':''}`} key={stream.id}><div className="stream-card__head"><div className="stream-icon"><ShieldCheck size={20}/></div><div><span className="eyebrow">{stream.source_type}</span><h3>{stream.name}</h3><small>{stream.source_name} · {stream.collector_name||'—'}</small></div><div className="row-actions"><span className={`health-pill ${stream.history_complete?'health-pill--online':'health-pill--degraded'}`}>{stream.history_complete?t('integrity.historyComplete'):t('integrity.historyPartial')}</span><span className={`health-pill health-pill--${stream.status.toLowerCase()}`}>{t(`status.${stream.status}`)}</span></div></div><div className="stream-stats"><div><span>{t('integrity.sequence')}</span><strong>{formatNumber(stream.current_sequence)}</strong></div><div><span>{t('integrity.validRecords')}</span><strong>{formatNumber(stream.valid_records)}</strong></div><div><span>{t('integrity.invalidRecords')}</span><strong>{formatNumber(stream.invalid_records)}</strong></div><div><span>{t('integrity.checkpoints')}</span><strong>{formatNumber(stream.checkpoint_count)}</strong></div></div>{!stream.history_complete&&stream.first_sequence&&<div className="secret-warning">{t('integrity.partialNote').replace('{sequence}',formatNumber(stream.first_sequence))}</div>}<div className="stream-hash"><span>{t('integrity.headHash')}</span><code>{stream.last_chain_hash||t('integrity.emptyStream')}</code></div>{canVerify && <button className="secondary-button verify-button" disabled={busy===stream.id} onClick={()=>verify(stream)}>{busy===stream.id?t('integrity.verifying'):t('integrity.verify')}</button>}</article>)}{!streams.length&&<div className="empty-state"><strong>{t('integrity.emptyTitle')}</strong><p>{t('integrity.emptyText')}</p></div>}</div>
  </div>
}
