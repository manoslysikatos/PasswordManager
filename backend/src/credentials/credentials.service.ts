import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import type { AuthUser } from '../common/auth.decorators.js';
import {
  assertVaultWriter,
  assertWriter,
  findCredentialFor,
  findVaultFor,
  writableCredentials,
} from '../common/credential-access.js';
import { flagForRotation, isOrgAdmin, unreachableBy } from '../common/rotation.js';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { CreateCredentialDto, RotateCredentialDto, ShareAccessDto, ShareCredentialDto, UpdateCredentialDto } from './dto.js';

/** What a list shows: plain fields only. Ciphertext comes with GET /credentials/:id, which is audited. */
const SUMMARY = {
  id: true,
  title: true,
  username: true,
  url: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.CredentialSelect;

const openTasks = { rotationTasks: { where: { resolvedAt: null }, select: { id: true } } } satisfies Prisma.CredentialSelect;

// Credentials live in vaults; each one has its own item key (decision 0012), so it can also be shared
// on its own. The server stores and hands out ciphertext; what it controls is who may read and write it.
@Injectable()
export class CredentialsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  // ─── Through a vault ───────────────────────────────────────

  async listInVault(vaultId: string, actor: AuthUser) {
    const { vault, level } = await findVaultFor(this.prisma, actor.id, vaultId);
    const credentials = await this.prisma.credential.findMany({
      where: { vaultId },
      select: { ...SUMMARY, ...openTasks, _count: { select: { shares: true } } },
      orderBy: { title: 'asc' },
    });
    return {
      vault: { ...vault, accessLevel: level },
      credentials: credentials.map(({ rotationTasks, _count, ...c }) => ({
        ...c,
        shareCount: _count.shares,
        needsRotation: rotationTasks.length > 0,
      })),
    };
  }

  /** Personal vault, or any group where the user is EDITOR or OWNER (decision 0012). */
  async create(vaultId: string, dto: CreateCredentialDto, actor: AuthUser) {
    const { level } = await findVaultFor(this.prisma, actor.id, vaultId);
    assertVaultWriter(level, 'add to');
    const credential = await this.prisma.credential.create({
      data: {
        vaultId,
        title: dto.title,
        username: dto.username || null,
        url: dto.url || null,
        encryptedItemKey: dto.encryptedItemKey,
        encryptedPassword: dto.encryptedPassword,
        encryptedNotes: dto.encryptedNotes ?? null,
        createdById: actor.id,
      },
      select: SUMMARY,
    });
    await this.audit.log('CREDENTIAL_CREATED', { userId: actor.id, targetType: 'credential', targetId: credential.id, metadata: { vaultId } });
    return { ...credential, vaultId };
  }

  // ─── Individually shared with me ───────────────────────────

  async listSharedWithMe(actor: AuthUser) {
    const shares = await this.prisma.credentialShare.findMany({
      where: { userId: actor.id },
      select: { accessLevel: true, grantedAt: true, credential: { select: SUMMARY } },
      orderBy: { credential: { title: 'asc' } },
    });
    return shares.map(({ credential, ...share }) => ({ ...credential, ...share }));
  }

  // ─── One credential ────────────────────────────────────────

  /**
   * The ciphertext and the item key the browser needs to open it. Through the vault the item key is
   * locked with the vault key (which the browser already has from GET /vaults); through a share, with
   * the user's own public key. Audited: the server cannot see the decryption, but it sees the fetch.
   */
  async get(id: string, actor: AuthUser) {
    const { credential: c, viaVault, share, level } = await findCredentialFor(this.prisma, actor.id, id);
    const throughVault = viaVault !== null;
    await this.audit.log('CREDENTIAL_VIEWED', { userId: actor.id, targetType: 'credential', targetId: id });
    return {
      id: c.id,
      // Someone who only has a share learns nothing about the vault it lives in.
      vaultId: throughVault ? c.vaultId : null,
      title: c.title,
      username: c.username,
      url: c.url,
      encryptedPassword: c.encryptedPassword,
      encryptedNotes: c.encryptedNotes,
      accessLevel: level,
      itemKey: throughVault
        ? { lockedWith: 'vaultKey' as const, encryptedItemKey: c.encryptedItemKey }
        : { lockedWith: 'publicKey' as const, encryptedItemKey: share!.encryptedItemKey },
      createdAt: c.createdAt,
      updatedAt: c.updatedAt,
    };
  }

  async update(id: string, dto: UpdateCredentialDto, actor: AuthUser) {
    const { level } = await findCredentialFor(this.prisma, actor.id, id);
    assertWriter(level, 'change');
    const data: Prisma.CredentialUpdateInput = {};
    if (dto.title !== undefined) data.title = dto.title;
    if (dto.username !== undefined) data.username = dto.username || null;
    if (dto.url !== undefined) data.url = dto.url || null;
    if (dto.encryptedPassword !== undefined) data.encryptedPassword = dto.encryptedPassword;
    if (dto.encryptedNotes !== undefined) data.encryptedNotes = dto.encryptedNotes;
    if (Object.keys(data).length === 0) throw new BadRequestException('Nothing to change');

    const credential = await this.prisma.credential.update({ where: { id }, data, select: SUMMARY });
    await this.audit.log('CREDENTIAL_UPDATED', {
      userId: actor.id,
      targetType: 'credential',
      targetId: id,
      metadata: { fields: Object.keys(data).join(',') },
    });
    return credential;
  }

  /** Its shares and rotation tasks go with it (cascade); the audit log keeps the history. */
  async remove(id: string, actor: AuthUser) {
    const { credential, viaVault } = await findCredentialFor(this.prisma, actor.id, id);
    assertVaultWriter(viaVault, 'delete');
    await this.prisma.credential.delete({ where: { id } });
    await this.audit.log('CREDENTIAL_DELETED', {
      userId: actor.id,
      targetType: 'credential',
      targetId: id,
      metadata: { vaultId: credential.vaultId, title: credential.title },
    });
  }

  // ─── Individual shares (decision 0012) ─────────────────────

  /** Who could receive a share: active users with a public key (the browser locks the item key with it). */
  recipients(actor: AuthUser) {
    return this.prisma.user.findMany({
      where: { status: 'ACTIVE', publicKey: { not: null }, id: { not: actor.id } },
      select: { id: true, name: true, email: true, publicKey: true },
      orderBy: { name: 'asc' },
    });
  }

  async listShares(id: string, actor: AuthUser) {
    const { viaVault } = await findCredentialFor(this.prisma, actor.id, id);
    assertVaultWriter(viaVault, 'manage the shares of');
    const shares = await this.prisma.credentialShare.findMany({
      where: { credentialId: id },
      select: { accessLevel: true, grantedAt: true, grantedById: true, user: { select: { id: true, name: true, email: true } } },
      orderBy: { grantedAt: 'asc' },
    });
    return shares.map(({ user, ...share }) => ({ ...share, userId: user.id, name: user.name, email: user.email }));
  }

  async share(id: string, dto: ShareCredentialDto, actor: AuthUser) {
    const { viaVault } = await findCredentialFor(this.prisma, actor.id, id);
    assertVaultWriter(viaVault, 'share');
    if (dto.userId === actor.id) throw new BadRequestException('You cannot share a credential with yourself');
    const user = await this.prisma.user.findUnique({ where: { id: dto.userId }, select: { status: true, publicKey: true } });
    if (!user || user.status !== 'ACTIVE' || !user.publicKey) {
      throw new BadRequestException('The recipient must be an active user who has registered');
    }

    try {
      await this.prisma.credentialShare.create({
        data: { credentialId: id, userId: dto.userId, encryptedItemKey: dto.encryptedItemKey, accessLevel: dto.accessLevel, grantedById: actor.id },
      });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        throw new ConflictException('The credential is already shared with this user');
      }
      throw error;
    }
    await this.audit.log('CREDENTIAL_SHARED', {
      userId: actor.id,
      targetType: 'credential',
      targetId: id,
      metadata: { userId: dto.userId, accessLevel: dto.accessLevel },
    });
    return { credentialId: id, userId: dto.userId, accessLevel: dto.accessLevel };
  }

  /** Viewer ↔ editor. The locked item key stays the same. */
  async changeShare(id: string, userId: string, dto: ShareAccessDto, actor: AuthUser) {
    const { viaVault } = await findCredentialFor(this.prisma, actor.id, id);
    assertVaultWriter(viaVault, 'manage the shares of');
    const updated = await this.prisma.credentialShare.updateMany({ where: { credentialId: id, userId }, data: { accessLevel: dto.accessLevel } });
    if (updated.count === 0) throw new NotFoundException('The credential is not shared with this user');
    await this.audit.log('CREDENTIAL_SHARED', {
      userId: actor.id,
      targetType: 'credential',
      targetId: id,
      metadata: { userId, accessLevel: dto.accessLevel },
    });
    return { credentialId: id, userId, accessLevel: dto.accessLevel };
  }

  /**
   * Takes a share away. The user may remember the password, so unless they can still open the
   * credential through its vault (or the org key), it goes on the rotation list (decision 0009).
   */
  async unshare(id: string, userId: string, actor: AuthUser) {
    const { viaVault } = await findCredentialFor(this.prisma, actor.id, id);
    assertVaultWriter(viaVault, 'manage the shares of');
    const rotationTasks = await this.prisma.$transaction(async (tx) => {
      const removed = await tx.credentialShare.deleteMany({ where: { credentialId: id, userId } });
      if (removed.count === 0) throw new NotFoundException('The credential is not shared with this user');
      if (await isOrgAdmin(tx, userId)) return 0;
      return flagForRotation(tx, { AND: [{ id }, unreachableBy(userId)] }, userId, actor.id);
    });
    await this.audit.log('CREDENTIAL_UNSHARED', { userId: actor.id, targetType: 'credential', targetId: id, metadata: { userId, rotationTasks } });
    return { rotationTasks };
  }

  // ─── Rotation (decisions 0009, 0010) ───────────────────────

  /**
   * Open rotation tasks this user can act on (they can change the credential). Holders of
   * ROTATE_CREDENTIALS see every open task, also those they cannot act on (canRotate: false): the
   * new password must be encrypted with the item key, so only someone who can open it can rotate it.
   */
  async rotationTasks(actor: AuthUser) {
    const writable = await writableCredentials(this.prisma, actor.id);
    const seeAll = actor.permissions.includes('ROTATE_CREDENTIALS');
    const tasks = await this.prisma.rotationTask.findMany({
      where: { resolvedAt: null, ...(seeAll ? {} : { credential: writable }) },
      select: {
        id: true,
        createdAt: true,
        exposedUserId: true,
        triggeredById: true,
        credential: { select: { ...SUMMARY, vault: { select: { id: true, name: true } } } },
      },
      orderBy: { createdAt: 'asc' },
    });
    const canAct = new Set(
      (await this.prisma.credential.findMany({ where: { AND: [{ id: { in: tasks.map((t) => t.credential.id) } }, writable] }, select: { id: true } })).map(
        (c) => c.id,
      ),
    );
    const people = new Map(
      (
        await this.prisma.user.findMany({
          where: { id: { in: [...new Set(tasks.flatMap((t) => [t.exposedUserId, t.triggeredById]))] } },
          select: { id: true, name: true, email: true },
        })
      ).map((u) => [u.id, u]),
    );
    return tasks.map(({ exposedUserId, triggeredById, ...task }) => ({
      ...task,
      exposedUser: people.get(exposedUserId) ?? null,
      triggeredBy: people.get(triggeredById) ?? null,
      canRotate: canAct.has(task.credential.id),
    }));
  }

  /**
   * The confirmation step of a guided rotation: the password was already changed at the service, so the
   * new one is stored and every open task of this credential is closed. Until then nothing changes.
   */
  async rotate(id: string, dto: RotateCredentialDto, actor: AuthUser) {
    const { level } = await findCredentialFor(this.prisma, actor.id, id);
    assertWriter(level, 'rotate');
    const resolved = await this.prisma.$transaction(async (tx) => {
      await tx.credential.update({ where: { id }, data: { encryptedPassword: dto.encryptedPassword } });
      const closed = await tx.rotationTask.updateMany({
        where: { credentialId: id, resolvedAt: null },
        data: { resolvedAt: new Date(), resolvedById: actor.id },
      });
      return closed.count;
    });
    await this.audit.log('CREDENTIAL_ROTATED', { userId: actor.id, targetType: 'credential', targetId: id, metadata: { resolvedTasks: resolved } });
    return { credentialId: id, resolvedTasks: resolved };
  }
}

