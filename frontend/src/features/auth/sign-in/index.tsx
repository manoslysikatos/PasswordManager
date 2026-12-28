import { useQuery } from '@tanstack/react-query'
import { Navigate, useSearch } from '@tanstack/react-router'
import { currentUser, needsSetup } from '@/lib/auth'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { AuthLayout } from '../auth-layout'
import { UserAuthForm } from './components/user-auth-form'

/**
 * Two cases on one page:
 * - no session: sign in with email and master password
 * - a session but no keys (reload, or "Lock"): unlock, with the email filled in
 * A fresh install (no users yet) goes to /setup instead.
 */
export function SignIn() {
  const { redirect } = useSearch({ from: '/(auth)/sign-in' })
  // staleTime 0: always ask again; a cached answer from before a sign-out would be wrong.
  const setup = useQuery({
    queryKey: ['setup-status'],
    queryFn: needsSetup,
    staleTime: 0,
  })
  const me = useQuery({
    queryKey: ['me-cookie'],
    queryFn: currentUser,
    staleTime: 0,
  })

  if (setup.data) return <Navigate to='/setup' replace />
  const unlocking = !!me.data

  return (
    <AuthLayout>
      <Card className='max-w-sm gap-4'>
        <CardHeader>
          <CardTitle className='text-lg tracking-tight'>
            {unlocking ? 'Unlock' : 'Sign in'}
          </CardTitle>
          <CardDescription>
            {unlocking
              ? 'Your keys were locked in this tab. Enter your master password to unlock them.'
              : 'Use your email and master password. Accounts are created by invitation from an admin.'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {me.isPending ? null : (
            <UserAuthForm redirectTo={redirect} email={me.data?.email} />
          )}
        </CardContent>
        <CardFooter>
          <p className='text-sm text-muted-foreground'>
            Your master password never leaves your browser, and the server
            cannot recover it.
          </p>
        </CardFooter>
      </Card>
    </AuthLayout>
  )
}
