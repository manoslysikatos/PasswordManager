import { createFileRoute, redirect } from '@tanstack/react-router'
import { useSession } from '@/stores/session-store'
import { AuthenticatedLayout } from '@/components/layout/authenticated-layout'

// Every page inside needs the keys unlocked in this tab, not just a server session:
// without the private key nothing could be decrypted anyway.
export const Route = createFileRoute('/_authenticated')({
  beforeLoad: ({ location }) => {
    if (!useSession.getState().privateKey) {
      throw redirect({ to: '/sign-in', search: { redirect: location.href } })
    }
  },
  component: AuthenticatedLayout,
})
