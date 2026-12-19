import { useLanguage } from '../context/LanguageContext'

export default function BrandMark({ compact = false }) {
  const { t } = useLanguage()
  return (
    <div className={`brand ${compact ? 'brand--compact' : ''}`}>
      <div className="brand__mark" aria-hidden="true">
        <span className="brand__core" />
        <span className="brand__ring brand__ring--one" />
        <span className="brand__ring brand__ring--two" />
      </div>
      {!compact && (
        <div>
          <div className="brand__title">DIGITAL BLACK BOX</div>
          <div className="brand__subtitle">{t('brand.subtitle')}</div>
        </div>
      )}
    </div>
  )
}
