import { useLanguage } from '../context/LanguageContext'

export default function ForbiddenPage(){
  const { t } = useLanguage()
  return <div className="screen-center"><div className="empty-state"><strong>{t('forbidden.title')}</strong><p>{t('forbidden.text')}</p></div></div>
}
