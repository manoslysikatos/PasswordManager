import { randomBytes } from 'node:crypto';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module.js';
import { configureApp } from '../src/app.setup.js';
import { hashVerifier } from '../src/common/crypto.js';
import { Permission } from '../src/generated/prisma/client.js';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { APP_TABLES } from './test-db.js';

// Credentials: through a vault, through an individual share, and the rotation list.
// The cast: Eleni (admin, org key), Nikos (team lead: CREATE_GROUPS, SHARE_CREDENTIALS; owns "Dev servers"),
// Vasilis (Developers → EDITOR), Kostas (Support → VIEWER), Maria (Security: ROTATE_CREDENTIALS, no vault),
// Petros (no role: gets a single credential), Niki (invited, not registered).
const b64 = (bytes = 32) => randomBytes(bytes).toString('base64');
const cipher = (bytes = 32) => `v1.${b64(12)}.${b64(bytes)}`;
const KDF = { version: 1, memory: 65536, iterations: 3, parallelism: 1 };
const lockedKey = () => `rsa.${b64()}`;

type TestUser = { id: string; email: string; authVerifier: string };

describe('Credentials (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  const roles: Record<string, string> = {};
  const as: Record<string, ReturnType<typeof request.agent>> = {};
  let eleni: TestUser, nikos: TestUser, vasilis: TestUser, kostas: TestUser, maria: TestUser, petros: TestUser, niki: TestUser;
  let vaultId: string;
  let credentialId: string;
  let otherId: string;

  async function createUser(email: string, opts: { invited?: boolean; roleIds?: string[] } = {}): Promise<TestUser> {
    const authVerifier = b64();
    const user = await prisma.user.create({
      data: opts.invited
        ? { email, name: email, status: 'INVITED' }
        : {
            email,
            name: email,
            status: 'ACTIVE',
            publicKey: `pk.${b64(16)}`,
            encryptedPrivateKey: cipher(64),
            kdfSalt: b64(16),
            kdfParams: KDF,
            authVerifierHash: await hashVerifier(authVerifier),
          },
    });
    for (const roleId of opts.roleIds ?? []) await prisma.userRole.create({ data: { userId: user.id, roleId } });
    return { id: user.id, email, authVerifier };
  }
  async function signIn(user: TestUser) {
    const agent = request.agent(app.getHttpServer());
    await agent.post('/auth/login').send({ email: user.email, authVerifier: user.authVerifier }).expect(200);
    return agent;
  }
  const newCredential = (title: string) => ({
    title,
    username: 'deploy',
    url: 'https://dev.example.com',
    encryptedItemKey: cipher(),
    encryptedPassword: cipher(),
    encryptedNotes: cipher(64),
  });
  const audited = (action: string, targetId: string) => prisma.auditLog.count({ where: { action: action as never, targetId } });

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
    app = moduleRef.createNestApplication();
    configureApp(app);
    await app.init();
    prisma = app.get(PrismaService);
    await prisma.$executeRawUnsafe(`TRUNCATE TABLE ${APP_TABLES.map((t) => `"${t}"`).join(', ')} RESTART IDENTITY CASCADE`);

    const role = async (name: string, permissions: Permission[]) =>
      (await prisma.role.create({ data: { name, permissions: { create: permissions.map((permission) => ({ permission })) } } })).id;
    roles.admin = await role('Admin', Object.values(Permission));
    roles.lead = await role('Team Lead', ['CREATE_GROUPS', 'SHARE_CREDENTIALS']);
    roles.devs = await role('Developers', []);
    roles.support = await role('Support', []);
    roles.security = await role('Security', ['ROTATE_CREDENTIALS']);

    eleni = await createUser('eleni@example.com', { roleIds: [roles.admin] });
    await prisma.orgKeyGrant.create({ data: { userId: eleni.id, encryptedOrgPrivateKey: lockedKey(), grantedById: eleni.id } });
    nikos = await createUser('nikos@example.com', { roleIds: [roles.lead] });
    vasilis = await createUser('vasilis@example.com', { roleIds: [roles.devs] });
    kostas = await createUser('kostas@example.com', { roleIds: [roles.support] });
    maria = await createUser('maria@example.com', { roleIds: [roles.security] });
    petros = await createUser('petros@example.com');
    niki = await createUser('niki@example.com', { invited: true });
    for (const [name, user] of Object.entries({ eleni, nikos, vasilis, kostas, maria, petros })) as[name] = await signIn(user);

    // Nikos creates the group and connects it to two roles; his browser locks the members' keys.
    vaultId = (await as.nikos!.post('/vaults').send({ name: 'Dev servers', encryptedVaultKey: lockedKey(), orgEncryptedVaultKey: lockedKey() }).expect(201))
      .body.id;
    await as.nikos!.post(`/vaults/${vaultId}/roles`).send({ roleId: roles.devs, accessLevel: 'EDITOR' }).expect(201);
    await as.nikos!.post(`/vaults/${vaultId}/roles`).send({ roleId: roles.support, accessLevel: 'VIEWER' }).expect(201);
    const pending = (await as.nikos!.get('/keys/pending').expect(200)).body.vaultKeys as { vaultId: string; userId: string; roleId: string }[];
    await as
      .nikos!.post('/keys/pending')
      .send({ vaultKeys: pending.map(({ vaultId, userId, roleId }) => ({ vaultId, userId, roleId, encryptedVaultKey: lockedKey() })) })
      .expect(201);
  });

  afterAll(async () => {
    await app.close();
  });

  describe('adding credentials to a vault', () => {
    it('is allowed to editors and owners, not to viewers or outsiders', async () => {
      await as.kostas!.post(`/vaults/${vaultId}/credentials`).send(newCredential('Viewer')).expect(403);
      await as.petros!.post(`/vaults/${vaultId}/credentials`).send(newCredential('Outsider')).expect(403);
      const res = await as.vasilis!.post(`/vaults/${vaultId}/credentials`).send(newCredential('Staging DB')).expect(201);
      expect(res.body).toMatchObject({ title: 'Staging DB', username: 'deploy', vaultId });
      expect(res.body).not.toHaveProperty('encryptedPassword');
      credentialId = res.body.id;
      otherId = (await as.nikos!.post(`/vaults/${vaultId}/credentials`).send(newCredential('CI token')).expect(201)).body.id;
      expect(await audited('CREDENTIAL_CREATED', credentialId)).toBe(1);
    });

    it('accepts only browser ciphertext for the secret fields', async () => {
      await as.vasilis!.post(`/vaults/${vaultId}/credentials`).send({ ...newCredential('Plain'), encryptedPassword: 'hunter2' }).expect(400);
      await as.vasilis!.post(`/vaults/${vaultId}/credentials`).send({ ...newCredential('No key'), encryptedItemKey: undefined }).expect(400);
      await as.vasilis!.post(`/vaults/${vaultId}/credentials`).send({ ...newCredential('Extra'), password: 'x' }).expect(400);
    });

    it('works in a personal vault, for its owner only', async () => {
      const personal = await prisma.vault.create({
        data: {
          name: 'Personal',
          type: 'PERSONAL',
          ownerId: petros.id,
          orgEncryptedVaultKey: lockedKey(),
          keys: { create: { userId: petros.id, encryptedVaultKey: lockedKey(), accessLevel: 'OWNER', grantedById: petros.id } },
        },
      });
      await as.petros!.post(`/vaults/${personal.id}/credentials`).send(newCredential('My email')).expect(201);
      await as.vasilis!.get(`/vaults/${personal.id}/credentials`).expect(403);
    });
  });

  describe('reading', () => {
    it('lists plain fields only, to anyone who can open the vault', async () => {
      const res = await as.kostas!.get(`/vaults/${vaultId}/credentials`).expect(200);
      expect(res.body.vault).toMatchObject({ id: vaultId, accessLevel: 'VIEWER' });
      expect(res.body.credentials.map((c: { title: string }) => c.title)).toEqual(['CI token', 'Staging DB']);
      expect(res.body.credentials[0]).not.toHaveProperty('encryptedPassword');
      expect(res.body.credentials[0]).toMatchObject({ shareCount: 0, needsRotation: false });
      // The org key opens every vault, without a vault key of her own.
      expect((await as.eleni!.get(`/vaults/${vaultId}/credentials`).expect(200)).body.vault.accessLevel).toBe('OWNER');
      await as.petros!.get(`/vaults/${vaultId}/credentials`).expect(403);
      await as.petros!.get(`/vaults/00000000-0000-4000-8000-000000000000/credentials`).expect(404);
    });

    it('gives the ciphertext and the vault-locked item key, and audits the view', async () => {
      const res = await as.kostas!.get(`/credentials/${credentialId}`).expect(200);
      expect(res.body).toMatchObject({
        id: credentialId,
        vaultId,
        accessLevel: 'VIEWER',
        encryptedPassword: expect.stringMatching(/^v1\./),
        itemKey: { lockedWith: 'vaultKey', encryptedItemKey: expect.stringMatching(/^v1\./) },
      });
      expect(await audited('CREDENTIAL_VIEWED', credentialId)).toBe(1);
    });

    it('hides a credential from someone who cannot reach it', async () => {
      await as.petros!.get(`/credentials/${credentialId}`).expect(404);
      await as.petros!.get('/credentials/not-a-uuid').expect(400);
    });
  });

  describe('changing and deleting', () => {
    it('lets editors change fields; null clears the optional ones', async () => {
      await as.kostas!.patch(`/credentials/${credentialId}`).send({ title: 'Viewer edit' }).expect(403);
      const res = await as.vasilis!.patch(`/credentials/${credentialId}`).send({ username: null, encryptedPassword: cipher() }).expect(200);
      expect(res.body).toMatchObject({ title: 'Staging DB', username: null });
      expect(await audited('CREDENTIAL_UPDATED', credentialId)).toBe(1);
    });

    it('rejects a missing title, an empty change and a new item key', async () => {
      await as.vasilis!.patch(`/credentials/${credentialId}`).send({ title: null }).expect(400);
      await as.vasilis!.patch(`/credentials/${credentialId}`).send({}).expect(400);
      await as.vasilis!.patch(`/credentials/${credentialId}`).send({ encryptedItemKey: cipher() }).expect(400);
    });

    it('lets vault editors delete, not viewers', async () => {
      await as.kostas!.delete(`/credentials/${otherId}`).expect(403);
      await as.vasilis!.delete(`/credentials/${otherId}`).expect(204);
      await as.vasilis!.get(`/credentials/${otherId}`).expect(404);
      expect(await audited('CREDENTIAL_DELETED', otherId)).toBe(1);
    });
  });

  describe('individual shares', () => {
    it('need SHARE_CREDENTIALS', async () => {
      await as.vasilis!.get('/credentials/recipients').expect(403);
      await as.vasilis!.post(`/credentials/${credentialId}/shares`).send({ userId: petros.id, accessLevel: 'VIEWER', encryptedItemKey: lockedKey() }).expect(403);
    });

    it('lists registered recipients with their public keys', async () => {
      const res = await as.nikos!.get('/credentials/recipients').expect(200);
      const ids = res.body.map((u: { id: string }) => u.id);
      expect(ids).toContain(petros.id);
      expect(ids).not.toContain(nikos.id);
      expect(ids).not.toContain(niki.id); // no public key yet
      expect(res.body.find((u: { id: string }) => u.id === petros.id).publicKey).toMatch(/^pk\./);
    });

    it('shares one credential with Petros, once', async () => {
      const share = { userId: petros.id, accessLevel: 'VIEWER', encryptedItemKey: lockedKey() };
      await as.nikos!.post(`/credentials/${credentialId}/shares`).send(share).expect(201);
      await as.nikos!.post(`/credentials/${credentialId}/shares`).send(share).expect(409);
      await as.nikos!.post(`/credentials/${credentialId}/shares`).send({ ...share, userId: nikos.id }).expect(400);
      await as.nikos!.post(`/credentials/${credentialId}/shares`).send({ ...share, userId: niki.id }).expect(400);
      await as.nikos!.post(`/credentials/${credentialId}/shares`).send({ ...share, accessLevel: 'OWNER' }).expect(400);
      const shares = await as.nikos!.get(`/credentials/${credentialId}/shares`).expect(200);
      expect(shares.body).toEqual([expect.objectContaining({ userId: petros.id, accessLevel: 'VIEWER', grantedById: nikos.id })]);
      expect(await audited('CREDENTIAL_SHARED', credentialId)).toBe(1);
    });

    it('Petros sees that credential, with the item key locked for him, and nothing about its vault', async () => {
      const shared = await as.petros!.get('/credentials/shared').expect(200);
      expect(shared.body).toEqual([expect.objectContaining({ id: credentialId, title: 'Staging DB', accessLevel: 'VIEWER' })]);
      const res = await as.petros!.get(`/credentials/${credentialId}`).expect(200);
      expect(res.body).toMatchObject({ vaultId: null, accessLevel: 'VIEWER', itemKey: { lockedWith: 'publicKey', encryptedItemKey: expect.stringMatching(/^rsa\./) } });
      await as.petros!.get(`/vaults/${vaultId}/credentials`).expect(403);
    });

    it('a share with EDITOR may change the credential, but never delete or re-share it', async () => {
      await as.petros!.patch(`/credentials/${credentialId}`).send({ url: 'https://x' }).expect(403);
      await as.nikos!.patch(`/credentials/${credentialId}/shares/${petros.id}`).send({ accessLevel: 'EDITOR' }).expect(200);
      await as.petros!.patch(`/credentials/${credentialId}`).send({ url: 'https://staging.example.com' }).expect(200);
      await as.petros!.delete(`/credentials/${credentialId}`).expect(403);
      await as.eleni!.post(`/credentials/${credentialId}/shares`).send({ userId: kostas.id, accessLevel: 'VIEWER', encryptedItemKey: lockedKey() }).expect(201);
    });

    it('only vault editors manage shares: a viewer with SHARE_CREDENTIALS cannot', async () => {
      await prisma.userRole.create({ data: { userId: kostas.id, roleId: roles.lead } });
      await as.kostas!.get(`/credentials/${credentialId}/shares`).expect(403);
      await prisma.userRole.delete({ where: { userId_roleId: { userId: kostas.id, roleId: roles.lead } } });
    });

    it('taking a share away puts the credential on the rotation list, unless the user can still open it', async () => {
      const kept = await as.nikos!.delete(`/credentials/${credentialId}/shares/${kostas.id}`).expect(200);
      expect(kept.body.rotationTasks).toBe(0); // Kostas still opens it through the vault
      const lost = await as.nikos!.delete(`/credentials/${credentialId}/shares/${petros.id}`).expect(200);
      expect(lost.body.rotationTasks).toBe(1);
      await as.nikos!.delete(`/credentials/${credentialId}/shares/${petros.id}`).expect(404);
      await as.petros!.get(`/credentials/${credentialId}`).expect(404);
      expect(await audited('CREDENTIAL_UNSHARED', credentialId)).toBe(2);
    });
  });

  describe('rotation', () => {
    it('lists the open task to whoever can rotate it', async () => {
      const res = await as.vasilis!.get('/rotation-tasks').expect(200);
      expect(res.body).toEqual([
        expect.objectContaining({
          credential: expect.objectContaining({ id: credentialId, vault: { id: vaultId, name: 'Dev servers' } }),
          exposedUser: expect.objectContaining({ id: petros.id }),
          triggeredBy: expect.objectContaining({ id: nikos.id }),
          canRotate: true,
        }),
      ]);
      expect((await as.kostas!.get('/rotation-tasks').expect(200)).body).toEqual([]); // viewer
      const list = await as.kostas!.get(`/vaults/${vaultId}/credentials`).expect(200);
      expect(list.body.credentials[0]).toMatchObject({ id: credentialId, needsRotation: true });
    });

    it('shows it, without the means to act, to ROTATE_CREDENTIALS holders who cannot open it', async () => {
      const res = await as.maria!.get('/rotation-tasks').expect(200);
      expect(res.body).toEqual([expect.objectContaining({ canRotate: false })]);
      await as.maria!.post(`/credentials/${credentialId}/rotate`).send({ encryptedPassword: cipher() }).expect(404);
    });

    it('confirming the new password closes the task', async () => {
      await as.kostas!.post(`/credentials/${credentialId}/rotate`).send({ encryptedPassword: cipher() }).expect(403);
      await as.vasilis!.post(`/credentials/${credentialId}/rotate`).send({ encryptedPassword: 'plain' }).expect(400);
      const res = await as.vasilis!.post(`/credentials/${credentialId}/rotate`).send({ encryptedPassword: cipher() }).expect(200);
      expect(res.body).toEqual({ credentialId, resolvedTasks: 1 });
      expect((await as.vasilis!.get('/rotation-tasks').expect(200)).body).toEqual([]);
      const task = await prisma.rotationTask.findFirstOrThrow({ where: { credentialId } });
      expect(task).toMatchObject({ resolvedById: vasilis.id, resolvedAt: expect.any(Date) });
      expect(await audited('CREDENTIAL_ROTATED', credentialId)).toBe(1);
    });
  });
});
