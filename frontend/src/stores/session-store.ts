import { create } from 'zustand'

export type Permission =
  | 'MANAGE_USERS'
  | 'MANAGE_ROLES'
  | 'CREATE_GROUPS'
  | 'SHARE_CREDENTIALS'
  | 'ROTATE_CREDENTIALS'
  | 'VIEW_AUDIT'
  | 'ORG_ADMIN'

export type SessionUser = {
  id: string
  email: string
  name: string
  permissions: Permission[]
}

type SessionState = {
  user: SessionUser | null
  /** The user's private key, unlocked in this tab. Non-extractable: page code can use it, not read it. */
  privateKey: CryptoKey | null
  publicKey: string | null
  unlock: (session: {
    user: SessionUser
    privateKey: CryptoKey
    publicKey: string
  }) => void
  /** Forgets the keys but keeps the server session: the master password unlocks it again. */
  lock: () => void
  /** Forgets everything (after sign-out or an expired session). */
  clear: () => void
}

// Deliberately NOT persisted (no localStorage, no cookie): the keys exist only in this tab's
// memory, and a reload locks the vault, like closing a safe.
export const useSession = create<SessionState>()((set) => ({
  user: null,
  privateKey: null,
  publicKey: null,
  unlock: ({ user, privateKey, publicKey }) =>
    set({ user, privateKey, publicKey }),
  lock: () => set({ privateKey: null }),
  clear: () => set({ user: null, privateKey: null, publicKey: null }),
}))

export const hasPermission = (
  user: SessionUser | null,
  permission: Permission
) => !!user?.permissions.includes(permission)
