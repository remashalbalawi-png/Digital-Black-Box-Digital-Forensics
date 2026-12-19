export function parseApiError(error, t) {
  const detail = error?.response?.data?.detail
  const result = { message: t('errors.generic'), fieldErrors: {}, code: null }

  if (!detail) {
    if (error?.code === 'ECONNABORTED') result.message = t('errors.timeout')
    else if (!error?.response) result.message = t('errors.network')
    return result
  }

  if (typeof detail === 'string') {
    result.message = detail
    return result
  }

  if (Array.isArray(detail)) {
    detail.forEach((item) => {
      const field = item?.loc?.at?.(-1) || item?.loc?.[item.loc.length - 1]
      if (field) result.fieldErrors[field] = item?.msg || t('errors.invalidField')
    })
    result.message = t('errors.validation')
    return result
  }

  if (typeof detail === 'object') {
    result.code = detail.code || null
    const translated = detail.code ? t(`errors.${detail.code}`) : null
    result.message = translated && translated !== `errors.${detail.code}`
      ? translated
      : (detail.message || t('errors.generic'))

    if (detail.field) result.fieldErrors[detail.field] = result.message

    if (Array.isArray(detail.errors)) {
      detail.errors.forEach((item) => {
        if (!item?.field) return
        const key = `validation.${item.field}.${item.type}`
        const specific = t(key)
        result.fieldErrors[item.field] = specific !== key
          ? specific
          : t(`validation.${item.field}.invalid`)
      })
    }
  }

  return result
}
