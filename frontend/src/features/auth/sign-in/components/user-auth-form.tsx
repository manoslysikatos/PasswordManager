import { useState } from 'react'
import { z } from 'zod'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { useNavigate } from '@tanstack/react-router'
import { Loader2, LogIn } from 'lucide-react'
import { toast } from 'sonner'
import { errorMessage } from '@/lib/api'
import { signIn } from '@/lib/auth'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { PasswordInput } from '@/components/password-input'

const formSchema = z.object({
  email: z.email({ error: 'Enter a valid email.' }),
  password: z.string().min(1, 'Enter your master password.'),
})

interface UserAuthFormProps extends React.HTMLAttributes<HTMLFormElement> {
  redirectTo?: string
  /** Filled in when unlocking an existing session. */
  email?: string
}

export function UserAuthForm({
  className,
  redirectTo,
  email,
  ...props
}: UserAuthFormProps) {
  const [isLoading, setIsLoading] = useState(false)
  const navigate = useNavigate()

  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: { email: email ?? '', password: '' },
  })

  async function onSubmit(data: z.infer<typeof formSchema>) {
    setIsLoading(true)
    try {
      const user = await signIn(data.email.trim().toLowerCase(), data.password)
      toast.success(`Welcome back, ${user.name}`)
      navigate({ to: redirectTo || '/', replace: true })
    } catch (error) {
      const message = errorMessage(error, 'Sign-in failed.')
      form.setError('password', {
        message:
          message === 'Invalid email or password'
            ? 'Wrong email or master password.'
            : message,
      })
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <Form {...form}>
      <form
        onSubmit={form.handleSubmit(onSubmit)}
        className={cn('grid gap-3', className)}
        {...props}
      >
        <FormField
          control={form.control}
          name='email'
          render={({ field }) => (
            <FormItem>
              <FormLabel>Email</FormLabel>
              <FormControl>
                <Input
                  autoComplete='username'
                  placeholder='name@example.com'
                  readOnly={!!email}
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
                  autoComplete='current-password'
                  autoFocus={!!email}
                  {...field}
                />
              </FormControl>
              <FormMessage />
            </FormItem>
          )}
        />
        <Button className='mt-2' disabled={isLoading}>
          {isLoading ? <Loader2 className='animate-spin' /> : <LogIn />}
          {isLoading ? 'Deriving key…' : email ? 'Unlock' : 'Sign in'}
        </Button>
      </form>
    </Form>
  )
}
