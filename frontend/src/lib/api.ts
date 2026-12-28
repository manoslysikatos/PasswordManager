import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'

/**
 * The backend, through Vite's /api proxy (vite.config.ts), so it is the same origin as the page.
 * The session lives in httpOnly cookies the page cannot read: nothing to store here.
 */
export const api = axios.create({ baseURL: '/api', withCredentials: true })

// Endpoints that must not trigger a refresh when they answer 401.
const NO_REFRESH = [
  '/auth/login',
  '/auth/prelogin',
  '/auth/refresh',
  '/auth/logout',
]

let refreshing: Promise<void> | null = null

/**
 * The access token lives 15 minutes. On a 401, ask once for a new one with the refresh cookie
 * (several failed calls share one refresh) and repeat the call. If that fails too, the 401 stands.
 */
api.interceptors.response.use(undefined, async (error: AxiosError) => {
  const request = error.config as
    (InternalAxiosRequestConfig & { retried?: boolean }) | undefined
  if (
    error.response?.status !== 401 ||
    !request ||
    request.retried ||
    NO_REFRESH.includes(request.url ?? '')
  ) {
    throw error
  }
  request.retried = true
  refreshing ??= api
    .post('/auth/refresh')
    .then(() => undefined)
    .finally(() => {
      refreshing = null
    })
  await refreshing
  return api(request)
})

/** The server's error message (NestJS puts it in `message`), for a toast or a form. */
export function errorMessage(
  error: unknown,
  fallback = 'Something went wrong'
): string {
  if (error instanceof AxiosError) {
    if (error.response?.status === 429) {
      return 'Too many attempts. Try again in a few minutes.'
    }
    const message = (error.response?.data as { message?: unknown } | undefined)
      ?.message
    if (typeof message === 'string') return message
    if (Array.isArray(message)) return message.join(', ')
  }
  return fallback
}
