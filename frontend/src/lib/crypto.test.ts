import { describe, expect, it } from 'vitest'
import {
  type KdfParams,
  decryptBytes,
  decryptText,
  deriveAuthVerifier,
  deriveEncryptionKey,
  deriveMasterKey,
  encryptBytes,
  encryptText,
  exportPublicKey,
  fingerprint,
  fromBase64,
  generateKeyPair,
  importAesKey,
  importPublicKey,
  lockPrivateKey,
  newSymmetricKey,
  openKey,
  openPrivateKey,
  sealKey,
  sealPrivateKey,
  toBase64,
  unlockPrivateKey,
} from './crypto'

// Light Argon2 settings so the tests run fast; production uses DEFAULT_KDF (64 MiB).
const FAST: KdfParams = {
  version: 1,
  memory: 1024,
  iterations: 1,
  parallelism: 1,
}
const SALT = toBase64(new Uint8Array(16).fill(7))

describe('master password', () => {
  it('gives the same master key for the same password and salt', async () => {
    const a = await deriveMasterKey('correct horse battery', SALT, FAST)
    const b = await deriveMasterKey('correct horse battery', SALT, FAST)
    expect(toBase64(a)).toBe(toBase64(b))
    expect(a).toHaveLength(32)
  })

  it('normalizes Unicode, so ά typed two ways is the same password', async () => {
    const composed = await deriveMasterKey('κωδικός-ά', SALT, FAST)
    const decomposed = await deriveMasterKey('κωδικός-α\u0301', SALT, FAST)
    expect(toBase64(composed)).toBe(toBase64(decomposed))
  })

  it('changes completely with another password or salt', async () => {
    const base = toBase64(await deriveMasterKey('password-one', SALT, FAST))
    expect(
      toBase64(await deriveMasterKey('password-two', SALT, FAST))
    ).not.toBe(base)
    const otherSalt = toBase64(new Uint8Array(16).fill(8))
    expect(
      toBase64(await deriveMasterKey('password-one', otherSalt, FAST))
    ).not.toBe(base)
  })

  it('splits into a verifier and an encryption key that do not reveal each other', async () => {
    const master = await deriveMasterKey('password-one', SALT, FAST)
    const verifier = await deriveAuthVerifier(master)
    expect(fromBase64(verifier)).toHaveLength(32)
    expect(verifier).not.toBe(toBase64(master))
    // The encryption key cannot be exported at all: page code can use it but never read it.
    const key = await deriveEncryptionKey(master)
    expect(key.extractable).toBe(false)
  })
})

describe('symmetric encryption (v1)', () => {
  it('round-trips text, Greek included, with a fresh IV each time', async () => {
    const key = await importAesKey(newSymmetricKey())
    const a = await encryptText(key, 'Κωδικός: tR7#vq2!')
    const b = await encryptText(key, 'Κωδικός: tR7#vq2!')
    expect(a).toMatch(/^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$/) // what the backend accepts
    expect(a).not.toBe(b)
    expect(await decryptText(key, a)).toBe('Κωδικός: tR7#vq2!')
  })

  it('refuses a wrong key and a changed ciphertext (AES-GCM is authenticated)', async () => {
    const key = await importAesKey(newSymmetricKey())
    const other = await importAesKey(newSymmetricKey())
    const sealed = await encryptText(key, 'secret')
    await expect(decryptText(other, sealed)).rejects.toThrow()
    const [v, iv, ct] = sealed.split('.')
    const bytes = fromBase64(ct!)
    bytes[0]! ^= 1
    await expect(
      decryptText(key, `${v}.${iv}.${toBase64(bytes)}`)
    ).rejects.toThrow()
  })

  it('locks one key with another (item key under vault key)', async () => {
    const vaultKey = await importAesKey(newSymmetricKey())
    const itemKey = newSymmetricKey()
    const locked = await encryptBytes(vaultKey, itemKey)
    expect(toBase64(await decryptBytes(vaultKey, locked))).toBe(
      toBase64(itemKey)
    )
  })
})

describe('key pairs', () => {
  it('locks the private key with the master password and opens it again', async () => {
    const master = await deriveMasterKey('password-one', SALT, FAST)
    const pair = await generateKeyPair()
    const locked = await lockPrivateKey(
      pair.privateKey,
      await deriveEncryptionKey(master)
    )

    const again = await deriveEncryptionKey(
      await deriveMasterKey('password-one', SALT, FAST)
    )
    const privateKey = await unlockPrivateKey(locked, again)
    expect(privateKey.extractable).toBe(false)

    const wrong = await deriveEncryptionKey(
      await deriveMasterKey('password-two', SALT, FAST)
    )
    await expect(unlockPrivateKey(locked, wrong)).rejects.toThrow()
  })

  it('seals a vault key for a user, through the exported public key', async () => {
    const user = await generateKeyPair()
    const spki = await exportPublicKey(user.publicKey)
    const vaultKey = newSymmetricKey()
    const sealed = await sealKey(await importPublicKey(spki), vaultKey)
    expect(sealed.startsWith('r1.')).toBe(true)
    expect(toBase64(await openKey(user.privateKey, sealed))).toBe(
      toBase64(vaultKey)
    )
  })

  it('seals the organization private key for an admin (hybrid h1)', async () => {
    const admin = await generateKeyPair()
    const org = await generateKeyPair()
    const sealed = await sealPrivateKey(admin.publicKey, org.privateKey)
    expect(sealed.split('.')).toHaveLength(4)

    const orgPrivate = await openPrivateKey(admin.privateKey, sealed)
    const vaultKey = newSymmetricKey()
    const forOrg = await sealKey(org.publicKey, vaultKey)
    expect(toBase64(await openKey(orgPrivate, forOrg))).toBe(toBase64(vaultKey))

    const stranger = await generateKeyPair()
    await expect(openPrivateKey(stranger.privateKey, sealed)).rejects.toThrow()
  })

  it('gives a stable, readable fingerprint', async () => {
    const spki = await exportPublicKey((await generateKeyPair()).publicKey)
    const print = await fingerprint(spki)
    expect(print).toMatch(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/)
    expect(await fingerprint(spki)).toBe(print)
  })
})
