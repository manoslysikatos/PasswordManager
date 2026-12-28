import { useQuery } from '@tanstack/react-query'
import { KeyRound, ShieldCheck } from 'lucide-react'
import { useSession } from '@/stores/session-store'
import { fingerprint } from '@/lib/crypto'
import { Badge } from '@/components/ui/badge'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Header } from '@/components/layout/header'
import { Main } from '@/components/layout/main'
import { ProfileDropdown } from '@/components/profile-dropdown'
import { Search } from '@/components/search'
import { ThemeSwitch } from '@/components/theme-switch'

/** For now: who is signed in, and proof that the keys are open in this tab. */
export function Home() {
  const user = useSession((s) => s.user)
  const publicKey = useSession((s) => s.publicKey)
  const print = useQuery({
    queryKey: ['fingerprint', publicKey],
    queryFn: () => fingerprint(publicKey!),
    enabled: !!publicKey,
  })
  // For the moment between sign-out and leaving the page.
  if (!user) return null

  return (
    <>
      <Header>
        <Search className='me-auto' />
        <ThemeSwitch />
        <ProfileDropdown />
      </Header>

      <Main>
        <div className='mb-6 space-y-1'>
          <h1 className='text-2xl font-bold tracking-tight'>
            Welcome, {user.name}
          </h1>
          <p className='text-muted-foreground'>{user.email}</p>
        </div>

        <div className='grid gap-4 md:grid-cols-2'>
          <Card>
            <CardHeader>
              <CardTitle className='flex items-center gap-2'>
                <ShieldCheck className='size-5' /> Your keys are unlocked
              </CardTitle>
              <CardDescription>
                Your private key was unlocked in this tab with a key derived
                from your master password. The server never saw it. Reloading
                the page or choosing Lock forgets it.
              </CardDescription>
            </CardHeader>
            <CardContent className='space-y-1'>
              <div className='text-sm text-muted-foreground'>
                Your public key fingerprint
              </div>
              <code className='font-mono text-sm'>{print.data ?? '…'}</code>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className='flex items-center gap-2'>
                <KeyRound className='size-5' /> Permissions
              </CardTitle>
              <CardDescription>
                From your roles. They decide what the server allows; what you
                can open depends on the keys you hold.
              </CardDescription>
            </CardHeader>
            <CardContent className='flex flex-wrap gap-2'>
              {user.permissions.length === 0 ? (
                <span className='text-sm text-muted-foreground'>None</span>
              ) : (
                user.permissions.map((p) => (
                  <Badge key={p} variant='secondary' className='font-mono'>
                    {p}
                  </Badge>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      </Main>
    </>
  )
}
