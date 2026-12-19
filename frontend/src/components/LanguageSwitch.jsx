import { Languages } from 'lucide-react'
import { useLanguage } from '../context/LanguageContext'

export default function LanguageSwitch({ compact = false }) {
  const { language, toggleLanguage } = useLanguage()
  return (
    <button
      type="button"
      className={`language-switch ${compact ? 'language-switch--compact' : ''}`}
      onClick={toggleLanguage}
      title={language === 'ar' ? 'Switch to English' : 'التبديل إلى العربية'}
      aria-label={language === 'ar' ? 'Switch to English' : 'التبديل إلى العربية'}
    >
      <Languages size={16}/>
      <span>{language === 'ar' ? 'EN' : 'AR'}</span>
    </button>
  )
}
