import { useState } from 'react'
import { z } from 'zod'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { useQuery } from '@tanstack/react-query'
import { Navigate, useNavigate } from '@tanstack/react-router'
import { KeyRound, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { errorMessage } from '@/lib/api'
import { needsSetup, setupOrganization, signIn } from '@/lib/auth'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { PasswordInput } from '@/components/password-input'
import { AuthLayout } from '../auth-layout'

const MIN_PASSWORD = 12

const formSchema = z
  .object({
    organizationName: z.string().trim().min(1, 'Enter the organization name.'),
    name: z.string().trim().min(1, 'Enter your name.'),
    email: z.email({ error: 'Enter a valid email.' }),
    password: z
      .string()
      .min(MIN_PASSWORD, `At least ${MIN_PASSWORD} characters.`),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, {
    path: ['confirm'],
    message: 'The passwords do not match.',
  })

type FormValues = z.infer<typeof formSchema>

/** First run only: creates the organization and its first admin (you). */
export function Setup() {
  const navigate = useNavigate()
  const [step, setStep] = useState<string | null>(null)
  const status = useQuery({ queryKey: ['setup-status'], queryFn: needsSetup })
  const form = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      organizationName: '',
      name: '',
      email: '',
      password: '',
      confirm: '',
    },
  })

  if (status.data === false) return <Navigate to='/sign-in' replace />

  async function onSubmit(values: FormValues) {
    const email = values.email.trim().toLowerCase()
    try {
      setStep('Creating keys in your browser…')
      await setupOrganization({ ...values, email })
      setStep('Signing in…')
      await signIn(email, values.password)
      toast.success('Organization created.')
      navigate({ to: '/', replace: true })
    } catch (error) {
      toast.error(errorMessage(error, 'Setup failed.'))
      setStep(null)
    }
  }

  const busy = step !== null

  return (
    <AuthLayout>
      <Card className='max-w-md gap-4'>
        <CardHeader>
          <CardTitle className='text-lg tracking-tight'>
            First-time setup
          </CardTitle>
          <CardDescription>
            Create the organization and its first admin. Your browser creates
            every key; the server only keeps locked copies.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Form {...form}>
            <form onSubmit={form.handleSubmit(onSubmit)} className='grid gap-3'>
              <FormField
                control={form.control}
                name='organizationName'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Organization</FormLabel>
                    <FormControl>
                      <Input disabled={busy} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name='name'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Your name</FormLabel>
                    <FormControl>
                      <Input autoComplete='name' disabled={busy} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name='email'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Email</FormLabel>
                    <FormControl>
                      <Input
                        autoComplete='username'
                        disabled={busy}
                        {...field}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name='password'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Master password</FormLabel>
                    <FormControl>
                      <PasswordInput
                        autoComplete='new-password'
                        disabled={busy}
                        {...field}
                      />
                    </FormControl>
                    <FormDescription>
                      At least {MIN_PASSWORD} characters. It cannot be recovered
                      if you forget it: another admin will issue you new keys.
                    </FormDescription>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name='confirm'
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Confirm master password</FormLabel>
                    <FormControl>
                      <PasswordInput
                        autoComplete='new-password'
                        disabled={busy}
                        {...field}
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <Button className='mt-2' disabled={busy}>
                {busy ? <Loader2 className='animate-spin' /> : <KeyRound />}
                {step ?? 'Create organization'}
              </Button>
            </form>
          </Form>
        </CardContent>
      </Card>
    </AuthLayout>
  )
}
