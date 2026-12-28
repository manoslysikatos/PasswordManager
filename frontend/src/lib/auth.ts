import { type SessionUser, useSession } from '@/stores/session-store'
import { api } from '@/lib/api'
import {
  DEFAULT_KDF,
  type KdfParams,
  deriveAuthVerifier,
  deriveEncryptionKey,
  deriveMasterKey,
  exportPublicKey,
  generateKeyPair,
  lockPrivateKey,
  newSymmetricKey,
  randomBytes,
  sealKey,
  sealPrivateKey,
  toBase64,
  unlockPrivateKey,
} from '@/lib/crypto'

/**
 * First run: the browser creates every key, and the server stores only what it may see.
 * - the admin's key pair (private key locked with the master password)
 * - the organization key pair (private key locked for the admin)
 * - the admin's personal vault key (locked for the admin and for the organization)
 */
export async function setupOrganization(input: {
  organizationName: string
  name: string
  email: string
  password: string
}) {
  const kdfSalt = toBase64(randomBytes(16))
  const masterKey = await deriveMasterKey(input.password, kdfSalt, DEFAULT_KDF)
  const [authVerifier, encryptionKey, admin, organization] = await Promise.all([
    deriveAuthVerifier(masterKey),
    deriveEncryptionKey(masterKey),
    generateKeyPair(),
    generateKeyPair(),
  ])
  const vaultKey = newSymmetricKey()

  await api.post('/setup', {
    email: input.email,
    name: input.name,
    publicKey: await exportPublicKey(admin.publicKey),
    encryptedPrivateKey: await lockPrivateKey(admin.privateKey, encryptionKey),
    kdfSalt,
    kdfParams: DEFAULT_KDF,
    authVerifier,
    organization: {
      name: input.organizationName,
      publicKey: await exportPublicKey(organization.publicKey),
      encryptedOrgPrivateKey: await sealPrivateKey(
        admin.publicKey,
        organization.privateKey
      ),
    },
    personalVault: {
      encryptedVaultKey: await sealKey(admin.publicKey, vaultKey),
      orgEncryptedVaultKey: await sealKey(organization.publicKey, vaultKey),
    },
  })
}

/**
 * Login and unlock, in two round trips:
 * 1. prelogin: the salt and Argon2 settings (a fake but stable answer for unknown emails)
 * 2. login with the verifier; the answer carries the locked private key, opened here
 */
export async function signIn(email: string, password: string) {
  const { data: kdf } = await api.post<{
    kdfSalt: string
    kdfParams: KdfParams
  }>('/auth/prelogin', { email })
  const masterKey = await deriveMasterKey(password, kdf.kdfSalt, kdf.kdfParams)
  const [authVerifier, encryptionKey] = await Promise.all([
    deriveAuthVerifier(masterKey),
    deriveEncryptionKey(masterKey),
  ])

  const { data } = await api.post<{
    user: { id: string; email: string; name: string }
    publicKey: string
    encryptedPrivateKey: string
  }>('/auth/login', { email, authVerifier })

  const privateKey = await unlockPrivateKey(
    data.encryptedPrivateKey,
    encryptionKey
  )
  // The permissions come from the guard's view of the user (roles may have changed since).
  const { data: user } = await api.get<SessionUser>('/auth/me')
  useSession.getState().unlock({ user, privateKey, publicKey: data.publicKey })
  return user
}

/** Ends the server session (the refresh token is revoked). The caller leaves the page, then calls clear(). */
export async function signOut() {
  await api.post('/auth/logout').catch(() => undefined)
}

/** Who holds the session cookie, if anyone; used to offer "unlock" instead of a blank sign-in. */
export async function currentUser(): Promise<SessionUser | null> {
  try {
    return (await api.get<SessionUser>('/auth/me')).data
  } catch {
    return null
  }
}

export async function needsSetup(): Promise<boolean> {
  return (await api.get<{ needsSetup: boolean }>('/setup/status')).data
    .needsSetup
}
