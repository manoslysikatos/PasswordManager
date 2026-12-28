import { useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { useSession } from '@/stores/session-store'
import { signOut } from '@/lib/auth'
import { ConfirmDialog } from '@/components/confirm-dialog'

interface SignOutDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function SignOutDialog({ open, onOpenChange }: SignOutDialogProps) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const handleSignOut = async () => {
    // Order matters:
    // 1. end the server session (the refresh token is revoked)
    // 2. drop cached data while still on this page (doing it after would also drop the
    //    queries the sign-in page has just started, which would then wait forever)
    // 3. leave the page, and only then forget user and keys, so it never renders without them
    await signOut()
    queryClient.clear()
    await navigate({ to: '/sign-in', replace: true })
    useSession.getState().clear()
  }

  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title='Sign out'
      desc='You will need your email and master password to sign in again.'
      confirmText='Sign out'
      cancelBtnText='Cancel'
      destructive
      handleConfirm={handleSignOut}
      className='sm:max-w-sm'
    />
  )
}
