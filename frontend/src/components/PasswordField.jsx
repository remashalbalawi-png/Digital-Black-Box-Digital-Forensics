import { Eye, EyeOff } from 'lucide-react'
import { useState } from 'react'
import FieldError from './FieldError'

export default function PasswordField({ label, value, onChange, error, help, autoComplete = 'new-password', placeholder = '••••••••••••' }) {
  const [visible, setVisible] = useState(false)
  return <label className={`form-field ${error ? 'form-field--error' : ''}`}>
    <span className="form-label">{label}</span>
    <div className="password-input-wrap">
      <input
        type={visible ? 'text' : 'password'}
        value={value}
        onChange={onChange}
        autoComplete={autoComplete}
        placeholder={placeholder}
        aria-invalid={Boolean(error)}
      />
      <button type="button" className="password-toggle" onClick={() => setVisible(v => !v)} tabIndex={-1}>
        {visible ? <EyeOff size={16}/> : <Eye size={16}/>}
      </button>
    </div>
    <FieldError message={error}/>
    {help && !error && <small className="field-help">{help}</small>}
  </label>
}
