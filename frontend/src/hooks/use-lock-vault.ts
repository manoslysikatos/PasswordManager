import { useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate } from '@tanstack/react-router'
import { useSession } from '@/stores/session-store'

/**
 * Forgets the keys in this tab and asks for the master password again; the server session stays.
 * The query cache goes too: decrypted data may live there.
 */
export function useLockVault() {
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()
  return async () => {
    queryClient.clear() // before leaving: see sign-out-dialog.tsx
    await navigate({
      to: '/sign-in',
      search: { redirect: location.href },
      replace: true,
    })
    useSession.getState().lock()
  }
}
