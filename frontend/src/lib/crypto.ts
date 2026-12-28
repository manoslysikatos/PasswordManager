/**
 * Zero-knowledge crypto, all in the browser (Architecture/Crypto Model).
 * The server only ever sees: the auth verifier, public keys and ciphertext in these formats:
 *
 *   v1.<iv>.<ct>             AES-GCM-256 with a symmetric key (12-byte IV)
 *   r1.<ct>                  RSA-OAEP-3072/SHA-256 with a public key (keys of 32 bytes)
 *   h1.<r1 ct>.<iv>.<ct>     hybrid: a fresh AES key locked with RSA, the payload with AES
 *                            (for payloads too large for RSA, such as a private key)
 *
 * Changing anything here makes existing data unreadable: add a new version instead.
 */
import { argon2id } from 'hash-wasm'

export type KdfParams = {
  version: number
  memory: number // KiB
  iterations: number
  parallelism: number
}

/** 64 MiB, 3 passes: above the OWASP minimum for Argon2id (19 MiB, 2 passes). */
export const DEFAULT_KDF: KdfParams = {
  version: 1,
  memory: 65536,
  iterations: 3,
  parallelism: 1,
}

const subtle = globalThis.crypto.subtle
const encoder = new TextEncoder()
const decoder = new TextDecoder()

const RSA_PARAMS: RsaHashedKeyGenParams = {
  name: 'RSA-OAEP',
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
}

// ─── Bytes ───────────────────────────────────────────────────

export function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(length))
}

function parts(text: string, prefix: string, count: number): string[] {
  const split = text.split('.')
  if (split[0] !== prefix || split.length !== count + 1) {
    throw new Error(`Not a ${prefix} ciphertext`)
  }
  return split.slice(1)
}

// ─── Master password ─────────────────────────────────────────

/** Master password → 32-byte master key. Never leaves the browser. */
export async function deriveMasterKey(
  password: string,
  kdfSalt: string,
  params: KdfParams
): Promise<Uint8Array<ArrayBuffer>> {
  if (params.version !== 1) throw new Error('Unknown KDF version')
  const hash = await argon2id({
    // NFKC: the same password typed on another keyboard or OS gives the same bytes.
    password: password.normalize('NFKC'),
    salt: fromBase64(kdfSalt),
    memorySize: params.memory,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: 32,
    outputType: 'binary',
  })
  return new Uint8Array(hash)
}

async function hkdf(masterKey: Uint8Array<ArrayBuffer>, info: string) {
  const base = await subtle.importKey('raw', masterKey, 'HKDF', false, [
    'deriveBits',
  ])
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0),
      info: encoder.encode(info),
    },
    base,
    256
  )
  return new Uint8Array(bits)
}

/** Sent to the server at login. A different HKDF branch from the encryption key, so it reveals nothing about it. */
export async function deriveAuthVerifier(
  masterKey: Uint8Array<ArrayBuffer>
): Promise<string> {
  return toBase64(await hkdf(masterKey, 'pm/auth/v1'))
}

/** Locks and unlocks the user's private key. */
export async function deriveEncryptionKey(
  masterKey: Uint8Array<ArrayBuffer>
): Promise<CryptoKey> {
  return importAesKey(await hkdf(masterKey, 'pm/enc/v1'))
}

// ─── Symmetric (vault keys, item keys, passwords) ────────────

/** A new random 256-bit key (vault key or item key), as raw bytes so it can be locked for others. */
export function newSymmetricKey(): Uint8Array<ArrayBuffer> {
  return randomBytes(32)
}

export function importAesKey(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

export async function encryptBytes(
  key: CryptoKey,
  data: Uint8Array<ArrayBuffer>
): Promise<string> {
  const iv = randomBytes(12)
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv }, key, data)
  return `v1.${toBase64(iv)}.${toBase64(new Uint8Array(ciphertext))}`
}

/** Fails (throws) if the ciphertext was changed or the key is wrong: AES-GCM is authenticated. */
export async function decryptBytes(
  key: CryptoKey,
  text: string
): Promise<Uint8Array<ArrayBuffer>> {
  const [iv, ciphertext] = parts(text, 'v1', 2)
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(iv!) },
    key,
    fromBase64(ciphertext!)
  )
  return new Uint8Array(plain)
}

export const encryptText = (key: CryptoKey, text: string) =>
  encryptBytes(key, encoder.encode(text))

export const decryptText = async (key: CryptoKey, text: string) =>
  decoder.decode(await decryptBytes(key, text))

// ─── Key pairs (users, organization) ─────────────────────────

/** Extractable, so the private key can be locked for storage; it is re-imported non-extractable on unlock. */
export function generateKeyPair(): Promise<CryptoKeyPair> {
  return subtle.generateKey(RSA_PARAMS, true, [
    'encrypt',
    'decrypt',
  ]) as Promise<CryptoKeyPair>
}

export async function exportPublicKey(key: CryptoKey): Promise<string> {
  return toBase64(new Uint8Array(await subtle.exportKey('spki', key)))
}

export function importPublicKey(spki: string): Promise<CryptoKey> {
  return subtle.importKey('spki', fromBase64(spki), RSA_PARAMS, false, [
    'encrypt',
  ])
}

async function exportPrivateKey(key: CryptoKey) {
  return new Uint8Array(await subtle.exportKey('pkcs8', key))
}

function importPrivateKey(pkcs8: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return subtle.importKey('pkcs8', pkcs8, RSA_PARAMS, false, ['decrypt'])
}

/** The user's private key, locked with the key derived from the master password (encryptedPrivateKey). */
export async function lockPrivateKey(
  privateKey: CryptoKey,
  encryptionKey: CryptoKey
): Promise<string> {
  return encryptBytes(encryptionKey, await exportPrivateKey(privateKey))
}

export async function unlockPrivateKey(
  locked: string,
  encryptionKey: CryptoKey
): Promise<CryptoKey> {
  return importPrivateKey(await decryptBytes(encryptionKey, locked))
}

/** A short, comparable fingerprint of a public key (SHA-256 of the SPKI), to spot a swapped key. */
export async function fingerprint(spki: string): Promise<string> {
  const digest = new Uint8Array(
    await subtle.digest('SHA-256', fromBase64(spki))
  )
  const hex = Array.from(digest.slice(0, 16), (b) =>
    b.toString(16).padStart(2, '0')
  ).join('')
  return hex.match(/.{4}/g)!.join(' ')
}

// ─── Locking keys for someone ────────────────────────────────

/** A 32-byte key (vault key, item key) locked with a public key. */
export async function sealKey(
  publicKey: CryptoKey,
  key: Uint8Array<ArrayBuffer>
): Promise<string> {
  const ciphertext = await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, key)
  return `r1.${toBase64(new Uint8Array(ciphertext))}`
}

export async function openKey(
  privateKey: CryptoKey,
  sealed: string
): Promise<Uint8Array<ArrayBuffer>> {
  const [ciphertext] = parts(sealed, 'r1', 1)
  return new Uint8Array(
    await subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      fromBase64(ciphertext!)
    )
  )
}

/** A private key locked for another key holder (the organization key for an admin). */
export async function sealPrivateKey(
  publicKey: CryptoKey,
  privateKey: CryptoKey
): Promise<string> {
  const aes = newSymmetricKey()
  const payload = await encryptBytes(
    await importAesKey(aes),
    await exportPrivateKey(privateKey)
  )
  const lockedAes = (await sealKey(publicKey, aes)).slice('r1.'.length)
  return `h1.${lockedAes}.${payload.slice('v1.'.length)}`
}

export async function openPrivateKey(
  privateKey: CryptoKey,
  sealed: string
): Promise<CryptoKey> {
  const [lockedAes, iv, ciphertext] = parts(sealed, 'h1', 3)
  const aes = await importAesKey(await openKey(privateKey, `r1.${lockedAes}`))
  return importPrivateKey(await decryptBytes(aes, `v1.${iv}.${ciphertext}`))
}
