import { ForbiddenException, NotFoundException } from '@nestjs/common';
import type { AccessLevel, Prisma } from '../generated/prisma/client.js';
import { hasOrgKey } from './vault-access.js';

type Db = Prisma.TransactionClient;

export const RANK: Record<AccessLevel, number> = { OWNER: 3, EDITOR: 2, VIEWER: 1 };
export const strongest = (levels: (AccessLevel | null | undefined)[]): AccessLevel | null =>
  levels.reduce<AccessLevel | null>((best, level) => (level && (!best || RANK[level] > RANK[best]) ? level : best), null);
export const canWrite = (level: AccessLevel | null) => level !== null && RANK[level] >= RANK.EDITOR;

/**
 * How a user can open a vault: with the org key (counts as OWNER: the admin can do anything), or with
 * their own vault keys (several ways in → the strongest counts). null = no way in.
 */
export async function vaultLevel(db: Db, userId: string, vaultId: string): Promise<AccessLevel | null> {
  if (await hasOrgKey(db, userId)) return 'OWNER';
  const keys = await db.vaultKey.findMany({ where: { vaultId, userId }, select: { accessLevel: true } });
  return strongest(keys.map((k) => k.accessLevel));
}

/** The vault, and how this user can open it. 404 if it does not exist, 403 if they cannot open it. */
export async function findVaultFor(db: Db, userId: string, vaultId: string) {
  const vault = await db.vault.findUnique({ where: { id: vaultId }, select: { id: true, name: true, type: true } });
  if (!vault) throw new NotFoundException('Vault not found');
  const level = await vaultLevel(db, userId, vaultId);
  if (!level) throw new ForbiddenException('You have no access to this vault');
  return { vault, level };
}

/**
 * The two ways to a credential (decision 0012):
 * - through its vault: the item key is locked with the vault key (credentials.encryptedItemKey)
 * - through an individual share: the item key is locked with the user's public key (credential_shares)
 * A credential the user cannot reach at all is reported as missing (404), so its existence does not leak.
 */
export async function findCredentialFor(db: Db, userId: string, credentialId: string) {
  const credential = await db.credential.findUnique({
    where: { id: credentialId },
    include: { shares: { where: { userId } } },
  });
  if (!credential) throw new NotFoundException('Credential not found');
  const viaVault = await vaultLevel(db, userId, credential.vaultId);
  const share = credential.shares[0] ?? null;
  if (!viaVault && !share) throw new NotFoundException('Credential not found');
  return { credential, viaVault, share, level: strongest([viaVault, share?.accessLevel])! };
}

/** Deleting or sharing a credential is a vault matter: it needs EDITOR or OWNER through the vault, not a share. */
export function assertVaultWriter(viaVault: AccessLevel | null, action: string): void {
  if (!canWrite(viaVault)) throw new ForbiddenException(`Only an editor of the vault can ${action} this credential`);
}

/** Changing a credential: EDITOR or OWNER through any way in (a share with EDITOR counts). */
export function assertWriter(level: AccessLevel, action: string): void {
  if (!canWrite(level)) throw new ForbiddenException(`Viewers cannot ${action} this credential`);
}

/** Credentials the user can change, as a query: for the rotation list. */
export async function writableCredentials(db: Db, userId: string): Promise<Prisma.CredentialWhereInput> {
  if (await hasOrgKey(db, userId)) return {};
  return {
    OR: [
      { vault: { keys: { some: { userId, accessLevel: { in: ['OWNER', 'EDITOR'] } } } } },
      { shares: { some: { userId, accessLevel: 'EDITOR' } } },
    ],
  };
}
