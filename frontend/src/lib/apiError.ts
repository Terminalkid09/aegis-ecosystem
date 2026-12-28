/**
 * Format a real Brain/axios error for the operator.
 * Keeps HTTP status and the server `detail` (string, FastAPI validation
 * array, or structured object) instead of replacing it with a generic text.
 */
export function apiErrorMessage(error: unknown): string {
  const response = (error as { response?: { status?: number; data?: { detail?: unknown } } })?.response
  const status = response?.status
  const detail = response?.data?.detail
  let text = ''

  if (typeof detail === 'string') {
    text = detail
  } else if (Array.isArray(detail)) {
    text = detail.map((item) => {
      if (typeof item === 'string') return item
      if (item && typeof item === 'object') {
        const row = item as { loc?: unknown[]; msg?: unknown; message?: unknown }
        const loc = Array.isArray(row.loc) ? row.loc.filter(part => part !== 'body').join('.') : ''
        const msg = typeof row.msg === 'string'
          ? row.msg
          : (typeof row.message === 'string' ? row.message : JSON.stringify(item))
        return loc ? `${loc}: ${msg}` : msg
      }
      return String(item)
    }).filter(Boolean).join('; ')
  } else if (detail && typeof detail === 'object') {
    const obj = detail as { message?: unknown; current_revision?: unknown }
    if (typeof obj.message === 'string') {
      text = obj.current_revision !== undefined
        ? `${obj.message} (current revision ${String(obj.current_revision)})`
        : obj.message
    } else {
      text = JSON.stringify(detail)
    }
  } else if (typeof (error as { message?: unknown })?.message === 'string') {
    text = (error as { message: string }).message
  }

  if (status !== undefined) {
    return text ? `HTTP ${status}: ${text}` : `HTTP ${status}`
  }
  return text || 'Request failed'
}
