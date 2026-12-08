import { queryOptions, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, setCsrfToken, type Session } from './api'

// null means "not signed in"; errors other than 401 propagate.
export const sessionQuery = queryOptions({
  queryKey: ['session'],
  queryFn: async (): Promise<Session | null> => {
    try {
      const s = await api<Session>('GET', '/auth/session')
      setCsrfToken(s.csrf_token ?? '')
      return s
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        setCsrfToken('')
        return null
      }
      throw e
    }
  },
  staleTime: 60_000,
})

export const setupStatusQuery = queryOptions({
  queryKey: ['setup-status'],
  queryFn: () => api<{ setup_required: boolean }>('GET', '/setup/status'),
  staleTime: 0,
})

/** The signed-in user. Only call inside the authenticated shell. */
export function useUser() {
  const { data } = useQuery(sessionQuery)
  if (!data) throw new Error('useUser called without a session')
  return data.user
}

export function useSignOut() {
  const qc = useQueryClient()
  return async () => {
    try {
      await api('POST', '/auth/logout')
    } finally {
      setCsrfToken('')
      qc.clear()
      window.location.assign('/login')
    }
  }
}
