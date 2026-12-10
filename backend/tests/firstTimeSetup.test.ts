import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import * as OTPAuth from 'otpauth';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadConfig, type AppConfig } from '../src/config/env.js';
import { applyMigrations, openDatabase } from '../src/db/database.js';
import { seedDatabase, type SeededFixtures } from '../src/db/seed.js';
import { buildServices, createApp, type AppServices } from '../src/app.js';

function totpNow(secretBase32: string): string {
  return new OTPAuth.TOTP({
    issuer: 'SecureExamPlatform',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate();
}

async function loginAdmin(app: ReturnType<typeof createApp>, fixtures: SeededFixtures) {
  const agent = request.agent(app);
  const s1 = await agent
    .post('/api/auth/admin/login')
    .send({ identifier: fixtures.admin.username, password: fixtures.admin.password })
    .expect(200);
  const s2 = await agent
    .post('/api/auth/admin/verify-mfa')
    .set('X-CSRF-Token', s1.body.csrfToken)
    .send({ totpCode: totpNow(fixtures.admin.totpSecret) })
    .expect(200);
  return { agent, csrfToken: s2.body.csrfToken as string };
}

describe('First-Time Password Setup (Conductor, Trustee & Initial Admin)', () => {
  let tmpDir: string;
  let config: AppConfig;
  let services: AppServices;
  let app: ReturnType<typeof createApp>;
  let fixtures: SeededFixtures;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exam-setup-test-'));
    config = loadConfig({
      NODE_ENV: 'test',
      SQLITE_PATH: ':memory:',
      PAPER_STORAGE_DIR: path.join(tmpDir, 'papers'),
      SMS_PROVIDER: 'mock',
      ADMIN_BOOTSTRAP_SECRET: 'TestBootstrapSecret!2026',
    });
    const db = openDatabase(config.sqlitePath);
    applyMigrations(db);
    fixtures = await seedDatabase(db, config);
    services = buildServices(db, config);
    app = createApp(services, { authRateLimitMax: 200 });
  });

  afterEach(() => {
    services.db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('allows pre-registered conductor to set first password and log in, blocks unauthorized registration and token reuse', async () => {
    const admin = await loginAdmin(app, fixtures);

    // Pre-register a new conductor without a password (first-time setup required)
    const created = await admin.agent
      .post('/api/admin/conductors')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({
        username: 'conductor.103',
        fullName: 'Invigilator Centre 103',
        phone: '+919900000203',
        centreId: fixtures.centres.c103,
      })
      .expect(201);

    const setupCode = created.body.setupCode as string;
    expect(setupCode).toBeTruthy();

    // Cannot log in before completing first-time password setup
    await request(app)
      .post('/api/auth/conductor/login')
      .send({ identifier: 'conductor.103', password: 'AnyPassword123!' })
      .expect(403);

    // Unauthorized person cannot activate a non-existent conductor account
    await request(app)
      .post('/api/auth/conductor/setup-password')
      .send({
        conductorId: 'attacker.fake',
        setupCode,
        newPassword: 'Conductor103!NewPass',
        confirmPassword: 'Conductor103!NewPass',
      })
      .expect(403);

    // Complete first-time setup with valid Conductor ID + setup code
    const newPassword = 'Conductor103!NewPass';
    await request(app)
      .post('/api/auth/conductor/setup-password')
      .send({
        conductorId: 'conductor.103',
        setupCode,
        newPassword,
        confirmPassword: newPassword,
      })
      .expect(200);

    // Setup token cannot be reused
    await request(app)
      .post('/api/auth/conductor/setup-password')
      .send({
        conductorId: 'conductor.103',
        setupCode,
        newPassword: 'AnotherPassword123!',
        confirmPassword: 'AnotherPassword123!',
      })
      .expect(401);

    // Conductor can now log in normally with Conductor ID + new password
    const condAgent = request.agent(app);
    await condAgent
      .post('/api/auth/conductor/login')
      .send({ identifier: 'conductor.103', password: newPassword })
      .expect(200);
    const dash = await condAgent.get('/api/conductor/dashboard').expect(200);
    expect(dash.body.centre.code).toBe('103');

    // Audit log must record activation without leaking setupCode or newPassword
    const auditText = JSON.stringify(services.audit.listRecent(30, 0));
    expect(auditText).toContain('conductor.account_activated');
    expect(auditText).not.toContain(setupCode);
    expect(auditText).not.toContain(newPassword);
  });

  it('allows trustee to set own password with unique setup code, prevents cross-trustee activation, and rejects expired/reused codes', async () => {
    const admin = await loginAdmin(app, fixtures);
    const t1 = fixtures.trustees[0]!;
    const t2 = fixtures.trustees[1]!;

    // Issue unique setup code for trustee.1
    const issued = await admin.agent
      .post(`/api/admin/users/${t1.userId}/setup-code`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({})
      .expect(201);
    const t1SetupCode = issued.body.setupCode as string;

    // Cross-trustee activation attempt: trustee.1's code used on trustee.2 MUST fail
    await request(app)
      .post('/api/auth/trustee/setup-password')
      .send({
        trusteeId: t2.username,
        setupCode: t1SetupCode,
        newPassword: 'CrossTrusteeAttack!2026',
        confirmPassword: 'CrossTrusteeAttack!2026',
      })
      .expect(401);

    // Expired setup token test (direct future timestamp check)
    await expect(
      services.authService.completeFirstTimePasswordSetup({
        role: 'trustee',
        identifier: t1.username,
        setupCode: t1SetupCode,
        newPassword: 'Trustee1!FreshPass2026',
        confirmPassword: 'Trustee1!FreshPass2026',
        ipAddress: '127.0.0.1',
        now: new Date(Date.now() + 48 * 60 * 60 * 1000),
      })
    ).rejects.toThrow(/expired/i);

    // Re-issue valid setup code for trustee.1 and complete setup
    const reissued = await admin.agent
      .post(`/api/admin/users/${t1.userId}/setup-code`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({})
      .expect(201);

    const newT1Pass = 'Trustee1!ActivatedPass2026';
    await request(app)
      .post('/api/auth/trustee/setup-password')
      .send({
        trusteeId: t1.username,
        setupCode: reissued.body.setupCode,
        newPassword: newT1Pass,
        confirmPassword: newT1Pass,
      })
      .expect(200);

    // Token cannot be reused
    await request(app)
      .post('/api/auth/trustee/setup-password')
      .send({
        trusteeId: t1.username,
        setupCode: reissued.body.setupCode,
        newPassword: newT1Pass,
        confirmPassword: newT1Pass,
      })
      .expect(401);

    // Trustee 1 logs in with new password + MFA
    const t1Agent = request.agent(app);
    const loginRes = await t1Agent
      .post('/api/auth/trustee/login')
      .send({ identifier: t1.username, password: newT1Pass })
      .expect(200);
    await t1Agent
      .post('/api/auth/trustee/verify-mfa')
      .set('X-CSRF-Token', loginRes.body.csrfToken)
      .send({ totpCode: totpNow(t1.totpSecret) })
      .expect(200);
    await t1Agent.get('/api/trustee/dashboard').expect(200);
  });

  it('supports secure first-administrator bootstrap when no admin exists and permanently disables it afterward', async () => {
    // On seeded DB (admin already exists), initial setup MUST be disabled
    const existingStatus = await request(app).get('/api/auth/admin/setup-status').expect(200);
    expect(existingStatus.body.initialSetupAvailable).toBe(false);

    await request(app)
      .post('/api/auth/admin/initial-setup')
      .send({
        adminId: 'rogue.admin',
        email: 'rogue@example.org',
        bootstrapSecret: 'TestBootstrapSecret!2026',
        newPassword: 'RoguePassword!2026',
        confirmPassword: 'RoguePassword!2026',
      })
      .expect(403);

    // Fresh DB with zero admins
    const freshDb = openDatabase(':memory:');
    applyMigrations(freshDb);
    const freshCfg = loadConfig({
      NODE_ENV: 'test',
      SQLITE_PATH: ':memory:',
      PAPER_STORAGE_DIR: path.join(tmpDir, 'fresh-papers'),
      SMS_PROVIDER: 'mock',
      ADMIN_BOOTSTRAP_SECRET: 'FreshOneTimeBootstrap!99',
    });
    const freshServices = buildServices(freshDb, freshCfg);
    const freshApp = createApp(freshServices, { authRateLimitMax: 200 });

    try {
      const statusBefore = await request(freshApp).get('/api/auth/admin/setup-status').expect(200);
      expect(statusBefore.body.initialSetupAvailable).toBe(true);

      // Wrong bootstrap secret -> denied 403
      await request(freshApp)
        .post('/api/auth/admin/initial-setup')
        .send({
          adminId: 'first.admin',
          email: 'admin@university.edu',
          bootstrapSecret: 'WrongSecret!',
          newPassword: 'FirstAdmin!StrongPass2026',
          confirmPassword: 'FirstAdmin!StrongPass2026',
        })
        .expect(403);

      // Valid bootstrap secret -> creates first admin + returns MFA secret
      const setupRes = await request(freshApp)
        .post('/api/auth/admin/initial-setup')
        .send({
          adminId: 'first.admin',
          email: 'admin@university.edu',
          bootstrapSecret: 'FreshOneTimeBootstrap!99',
          newPassword: 'FirstAdmin!StrongPass2026',
          confirmPassword: 'FirstAdmin!StrongPass2026',
        })
        .expect(201);

      expect(setupRes.body.activated).toBe(true);
      expect(setupRes.body.mfaSecret).toBeTruthy();

      // Setup is now permanently disabled
      const statusAfter = await request(freshApp).get('/api/auth/admin/setup-status').expect(200);
      expect(statusAfter.body.initialSetupAvailable).toBe(false);

      await request(freshApp)
        .post('/api/auth/admin/initial-setup')
        .send({
          adminId: 'second.admin',
          email: 'second@university.edu',
          bootstrapSecret: 'FreshOneTimeBootstrap!99',
          newPassword: 'SecondAdmin!StrongPass2026',
          confirmPassword: 'SecondAdmin!StrongPass2026',
        })
        .expect(403);

      // First admin can now log in normally + complete TOTP MFA
      const adminAgent = request.agent(freshApp);
      const l1 = await adminAgent
        .post('/api/auth/admin/login')
        .send({ identifier: 'first.admin', password: 'FirstAdmin!StrongPass2026' })
        .expect(200);
      await adminAgent
        .post('/api/auth/admin/verify-mfa')
        .set('X-CSRF-Token', l1.body.csrfToken)
        .send({ totpCode: totpNow(setupRes.body.mfaSecret) })
        .expect(200);
      await adminAgent.get('/api/admin/dashboard').expect(200);

      // Audit logs never contain password or bootstrap secret
      const auditText = JSON.stringify(freshServices.audit.listRecent(20, 0));
      expect(auditText).toContain('admin.account_activated');
      expect(auditText).not.toContain('FirstAdmin!StrongPass2026');
      expect(auditText).not.toContain('FreshOneTimeBootstrap!99');
    } finally {
      freshDb.close();
    }
  });
});
