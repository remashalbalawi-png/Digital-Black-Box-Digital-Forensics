import { ScrollText } from 'lucide-react'
import { useEffect, useState } from 'react'
import api from '../lib/api'
import { parseApiError } from '../lib/apiError'
import { useLanguage } from '../context/LanguageContext'

export default function AuditPage() {
  const { t, formatDate, auditAction } = useLanguage()
  const [items, setItems] = useState([])
  const [error, setError] = useState('')

  useEffect(() => {
    api.get('/audit', { params: { limit: 100 } })
      .then((response) => setItems(response.data.items))
      .catch((requestError) => setError(parseApiError(requestError, t).message || t('audit.loadError')))
  }, [])

  return <div className="content-stack">
    <div className="page-head page-head--compact"><div><span className="eyebrow">{t('audit.eyebrow')}</span><h1>{t('audit.title')}</h1><p>{t('audit.subtitle')}</p></div></div>
    {error && <div className="alert alert--error"><span>{error}</span></div>}
    <section className="panel panel--table">
      <div className="data-table-wrap"><table className="data-table">
        <thead><tr><th>{t('audit.time')}</th><th>{t('audit.action')}</th><th>{t('audit.user')}</th><th>{t('audit.resource')}</th><th>{t('audit.origin')}</th></tr></thead>
        <tbody>{items.map((item) => <tr key={item.id}>
          <td className="mono-cell">{formatDate(item.created_at)}</td>
          <td><span className="audit-action"><ScrollText size={14}/>{auditAction(item.action)}</span></td>
          <td>{item.username || t('audit.systemUnknown')}</td>
          <td className="mono-cell">{item.resource_type ? `${item.resource_type}${item.resource_id ? ` #${item.resource_id}` : ''}` : '—'}</td>
          <td className="mono-cell">{item.ip_address || '—'}</td>
        </tr>)}</tbody>
      </table></div>
    </section>
  </div>
}
