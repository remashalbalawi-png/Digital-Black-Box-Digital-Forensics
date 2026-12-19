import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import api from '../lib/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const raw = localStorage.getItem('dbb_user')
    try { return raw ? JSON.parse(raw) : null } catch { return null }
  })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const token = localStorage.getItem('dbb_access_token')
    if (!token) { setLoading(false); return }
    api.get('/auth/me')
      .then(({ data }) => {
        setUser(data)
        localStorage.setItem('dbb_user', JSON.stringify(data))
      })
      .catch(() => clearLocalSession())
      .finally(() => setLoading(false))
  }, [])

  function clearLocalSession() {
    localStorage.removeItem('dbb_access_token')
    localStorage.removeItem('dbb_user')
    setUser(null)
  }

  async function login(username, password) {
    const { data } = await api.post('/auth/login', { username: username.trim(), password })
    localStorage.setItem('dbb_access_token', data.access_token)
    localStorage.setItem('dbb_user', JSON.stringify(data.user))
    setUser(data.user)
    return data.user
  }

  function logout({ remote = true } = {}) {
    if (remote) api.post('/auth/logout').catch(() => {})
    clearLocalSession()
  }

  const hasPermission = (code) => Boolean(user?.permissions?.includes(code))
  const value = useMemo(() => ({ user, loading, login, logout, hasPermission }), [user, loading])
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export const useAuth = () => useContext(AuthContext)
