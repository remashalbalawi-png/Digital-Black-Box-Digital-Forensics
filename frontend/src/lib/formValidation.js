const usernameRegex = /^[A-Za-z0-9_.-]+$/
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

export function passwordScore(value) {
  return [
    /[a-z]/.test(value),
    /[A-Z]/.test(value),
    /\d/.test(value),
    /[^A-Za-z0-9]/.test(value),
  ].filter(Boolean).length
}

export function validatePassword(value, t, field = 'password') {
  if (!value) return t(`validation.${field}.required`)
  if (value.length < 10) return t(`validation.${field}.min`)
  if (passwordScore(value) < 3) return t(`validation.${field}.strength`)
  return ''
}

export function validateCreateUser(form, t) {
  const errors = {}
  const username = form.username.trim()
  const fullName = form.full_name.trim().replace(/\s+/g, ' ')
  const email = form.email.trim()

  if (!username) errors.username = t('validation.username.required')
  else if (username.length < 3) errors.username = t('validation.username.min')
  else if (username.length > 100) errors.username = t('validation.username.max')
  else if (!usernameRegex.test(username)) errors.username = t('validation.username.pattern')

  if (!fullName) errors.full_name = t('validation.full_name.required')
  else if (fullName.length < 2) errors.full_name = t('validation.full_name.min')
  else if (fullName.length > 150) errors.full_name = t('validation.full_name.max')

  if (email && !emailRegex.test(email)) errors.email = t('validation.email.invalid')
  if (!form.role_id) errors.role_id = t('validation.role_id.required')

  const passwordError = validatePassword(form.password, t)
  if (passwordError) errors.password = passwordError

  return errors
}

export function validateEditUser(form, t) {
  const errors = {}
  const fullName = (form.full_name || '').trim().replace(/\s+/g, ' ')
  const email = (form.email || '').trim()

  if (!fullName) errors.full_name = t('validation.full_name.required')
  else if (fullName.length < 2) errors.full_name = t('validation.full_name.min')
  else if (fullName.length > 150) errors.full_name = t('validation.full_name.max')
  if (email && !emailRegex.test(email)) errors.email = t('validation.email.invalid')
  if (!form.role_id) errors.role_id = t('validation.role_id.required')
  return errors
}

export function validatePasswordChange({ current_password, new_password, confirm_password }, t, requireCurrent = true) {
  const errors = {}
  if (requireCurrent && !current_password) errors.current_password = t('validation.current_password.required')
  const passwordError = validatePassword(new_password, t, 'new_password')
  if (passwordError) errors.new_password = passwordError
  if (!confirm_password) errors.confirm_password = t('validation.confirm_password.required')
  else if (new_password !== confirm_password) errors.confirm_password = t('validation.confirm_password.match')
  return errors
}
