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

async function loginPrivileged(
  app: ReturnType<typeof createApp>,
  role: 'trustee' | 'admin',
  identifier: string,
  password: string,
  totpSecret: string
) {
  const agent = request.agent(app);
  const step1 = await agent
    .post(`/api/auth/${role}/login`)
    .send({ identifier, password })
    .expect(200);

  const mfaRes = await agent
    .post(`/api/auth/${role}/verify-mfa`)
    .set('X-CSRF-Token', step1.body.csrfToken)
    .send({ totpCode: totpNow(totpSecret) })
    .expect(200);
  return { agent, csrfToken: mfaRes.body.csrfToken as string };
}

async function loginStudentWithOtp(
  app: ReturnType<typeof createApp>,
  identifier: string,
  password: string
) {
  const agent = request.agent(app);
  const step1 = await agent
    .post('/api/auth/student/login')
    .send({ identifier, password })
    .expect(200);

  const step2 = await agent
    .post('/api/auth/student/verify-otp')
    .set('X-CSRF-Token', step1.body.csrfToken)
    .send({ challengeId: step1.body.challengeId, otpCode: step1.body.delivery.devMockOtp })
    .expect(200);

  return { agent, csrfToken: step2.body.csrfToken as string };
}

async function authorizePaperWith3Trustees(
  app: ReturnType<typeof createApp>,
  fixtures: SeededFixtures
) {
  for (let i = 0; i < 3; i++) {
    const t = await loginPrivileged(
      app,
      'trustee',
      fixtures.trustees[i]!.username,
      fixtures.trustees[i]!.password,
      fixtures.trustees[i]!.totpSecret
    );
    await t.agent
      .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
      .set('X-CSRF-Token', t.csrfToken)
      .send({ decision: 'approve' })
      .expect(200);
  }
}

describe('Phase 15: Real-Time Leak Detection & Emergency Lockdown', () => {
  let tmpDir: string;
  let config: AppConfig;
  let services: AppServices;
  let app: ReturnType<typeof createApp>;
  let fixtures: SeededFixtures;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exam-lockdown-test-'));
    config = loadConfig({
      NODE_ENV: 'test',
      SQLITE_PATH: ':memory:',
      PAPER_STORAGE_DIR: path.join(tmpDir, 'papers'),
      SMS_PROVIDER: 'mock',
      SECURITY_ALERT_EMAILS: 'secops@example.org',
      SECURITY_ALERT_PHONES: '+919900009999',
    });
    const db = openDatabase(config.sqlitePath);
    applyMigrations(db);
    fixtures = await seedDatabase(db, config);
    services = buildServices(db, config);
    app = createApp(services, { authRateLimitMax: 200, bulkBurstThreshold: 5 });
  });

  afterEach(() => {
    services.db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('1. Unauthorized paper access triggers HIGH security alerts & notifications without false-positive lockdown on 1 failed login', async () => {
    // False-positive protection: a single failed login must NOT lock the exam
    const lowRes = await services.leakDetectionService.evaluateSignal({
      type: 'auth.failed_login',
      examId: fixtures.examId,
      actorUserId: fixtures.students.s101.userId,
      actorRole: 'student',
    });
    expect(lowRes.severity).toBe('LOW');
    expect(lowRes.incidentCreated).toBe(false);
    expect(services.lockdownService.getPaperLockState(fixtures.examId)?.lifecycleState).toBe('PENDING_APPROVAL');

    // Unauthorized direct /api/papers probe by admin -> triggers HIGH alert + notifications
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );
    await admin.agent.get('/api/papers/download').expect(403);

    const secRes = await admin.agent.get('/api/admin/security/incidents').expect(200);
    expect(secRes.body.incidents.length).toBeGreaterThanOrEqual(1);
    expect(secRes.body.incidents[0].severity).toBe('HIGH');
    expect(secRes.body.incidents[0].detection_rule).toBe('paper.unauthorized_access');
    expect(secRes.body.notifications.length).toBeGreaterThanOrEqual(1);
  });

  it('2. Invalid Ed25519 release signature or tampered ciphertext blocks release and activates CRITICAL lockdown', async () => {
    await authorizePaperWith3Trustees(app, fixtures);

    // Tamper release Ed25519 signature in DB -> verifyAuthorizedReleaseForExam must fail closed & lock paper
    services.db
      .prepare("UPDATE release_requests SET ed25519_release_signature = 'tamperedSig==' WHERE id = ?")
      .run(fixtures.releaseRequestId);

    const check = services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId);
    expect(check.authorized).toBe(false);
    expect(services.lockdownService.getPaperLockState(fixtures.examId)?.lifecycleState).toBe('LOCKDOWN');

    // Also verify encrypted file tamper detection on disk triggers CRITICAL lockdown
    const pvRow = services.db
      .prepare('SELECT storage_filename FROM paper_versions WHERE id = ?')
      .get(fixtures.paperVersionId) as { storage_filename: string };
    const blobPath = path.join(config.paperStorageDir, pvRow.storage_filename);
    const originalBytes = fs.readFileSync(blobPath);
    const corrupted = Buffer.from(originalBytes);
    corrupted[0] = (corrupted[0] ?? 0) ^ 0xff;
    fs.writeFileSync(blobPath, corrupted);

    const integrity = services.paperService.verifyPaperIntegrity(fixtures.examId);
    expect(integrity.valid).toBe(false);
    expect(integrity.incidentId).toMatch(/^INC-/);
  });

  it('3. Replayed tokens are detected, raise alerts, and escalate to containment', async () => {
    await authorizePaperWith3Trustees(app, fixtures);

    const student = await loginStudentWithOtp(
      app,
      fixtures.students.s101.regNo,
      fixtures.students.s101.password
    );
    const tokenRes = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(200);

    // Legitimate first use succeeds
    await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tokenRes.body.accessToken })
      .expect(200);

    // Replay attempt -> denied 401 and incident logged + session terminated
    await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tokenRes.body.accessToken })
      .expect(401);

    const incidents = services.lockdownService.listIncidents(10) as Array<{ detection_rule: string; severity: string }>;
    expect(incidents.some((i) => i.detection_rule === 'token.replay_attempt')).toBe(true);
  });

  it('4. Suspicious bulk access burst triggers containment (HTTP 429 & incident)', async () => {
    await authorizePaperWith3Trustees(app, fixtures);

    const student = await loginStudentWithOtp(
      app,
      fixtures.students.s101.regNo,
      fixtures.students.s101.password
    );

    // Threshold configured to 5 in 10s for this test suite
    for (let i = 0; i < 4; i++) {
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/access-token`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({})
        .expect(200);
    }

    // 5th rapid burst call -> blocked with 429 & api.bulk_access_burst containment
    await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(429);

    const incidents = services.lockdownService.listIncidents(10) as Array<{ detection_rule: string }>;
    expect(incidents.some((i) => i.detection_rule === 'api.bulk_access_burst')).toBe(true);
  });

  it('5, 6, 7, 8, 9. Emergency lockdown revokes tokens, blocks students/conductors/admin bypass, preserves files & evidence, and requires 3-of-5 trustee recovery', async () => {
    await authorizePaperWith3Trustees(app, fixtures);

    const student = await loginStudentWithOtp(
      app,
      fixtures.students.s101.regNo,
      fixtures.students.s101.password
    );
    // Student gets an active access token before lockdown
    const tokenRes = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(200);

    // Trigger CRITICAL emergency lockdown
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );
    const lockRes = await admin.agent
      .post('/api/admin/security/lockdown')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, reason: 'Confirmed suspected paper leak outside centre' })
      .expect(201);
    const incidentId = lockRes.body.incidentId as string;

    // (5) Active exam access tokens are revoked
    const tokRow = services.db
      .prepare('SELECT revoked_at FROM exam_access_tokens WHERE jti = ?')
      .get(tokenRes.body.jti) as { revoked_at: string | null };
    expect(tokRow.revoked_at).not.toBeNull();

    // (6) Locked paper cannot be accessed by another verified student (403), nor with earlier revoked token (401)
    const student2 = await loginStudentWithOtp(
      app,
      fixtures.students.s102.regNo,
      fixtures.students.s102.password
    );
    await student2.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student2.csrfToken)
      .send({})
      .expect(403);

    await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tokenRes.body.accessToken })
      .expect(401);

    // Conductor dashboard reflects LOCKDOWN metadata only (and zero paper content)
    const cond = request.agent(app);
    await cond
      .post('/api/auth/conductor/login')
      .send({ identifier: fixtures.conductors.c101.username, password: fixtures.conductors.c101.password })
      .expect(200);
    const condDash = await cond.get('/api/conductor/dashboard').expect(200);
    expect(condDash.body.exams[0].lockdownActive).toBe(true);
    expect(condDash.body.exams[0].paperLifecycleState).toBe('LOCKDOWN');

    // (7) Ordinary administrator CANNOT bypass lockdown or delete/tamper incident logs
    await admin.agent
      .post('/api/admin/release-requests')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, sessionIdentifier: 'BYPASS-ATTEMPT' })
      .expect(423);
    await admin.agent
      .post(`/api/trustee/incidents/${incidentId}/recovery-vote`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ decision: 'reauthorize' })
      .expect(403);
    expect(() => services.db.prepare('DELETE FROM security_incidents').run()).toThrow(/cannot be deleted/i);
    expect(() => services.db.prepare("UPDATE security_incidents SET severity = 'LOW'").run()).toThrow(/immutable/i);

    // (9) Encrypted paper file, trustee votes, and forensic audit logs are preserved
    const pvRow = services.db
      .prepare('SELECT storage_filename FROM paper_versions WHERE id = ?')
      .get(fixtures.paperVersionId) as { storage_filename: string };
    expect(fs.existsSync(path.join(config.paperStorageDir, pvRow.storage_filename))).toBe(true);
    const voteCount = (
      services.db.prepare('SELECT COUNT(*) as cnt FROM trustee_votes').get() as { cnt: number }
    ).cnt;
    expect(voteCount).toBe(3);
    expect(services.audit.verifyChain().valid).toBe(true);

    // (8) Authorized recovery procedure: Admin investigates -> requests recovery -> 3-of-5 trustees vote 'reauthorize'
    await admin.agent
      .post(`/api/admin/security/incidents/${incidentId}/investigate`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ notes: 'Audited logs and storage checksums; false alarm verified.' })
      .expect(200);
    expect(services.lockdownService.getPaperLockState(fixtures.examId)?.lifecycleState).toBe('UNDER_INVESTIGATION');

    await admin.agent
      .post(`/api/admin/security/incidents/${incidentId}/request-recovery`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ outcomeSummary: 'Ready for 3-of-5 trustee recovery quorum.' })
      .expect(200);
    expect(services.lockdownService.getPaperLockState(fixtures.examId)?.lifecycleState).toBe('RECOVERY_PENDING');

    // 2 trustee recovery votes -> still RECOVERY_PENDING!
    for (let i = 0; i < 2; i++) {
      const t = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[i]!.username,
        fixtures.trustees[i]!.password,
        fixtures.trustees[i]!.totpSecret
      );
      const r = await t.agent
        .post(`/api/trustee/incidents/${incidentId}/recovery-vote`)
        .set('X-CSRF-Token', t.csrfToken)
        .send({ decision: 'reauthorize' })
        .expect(200);
      expect(r.body.paperState).toBe('RECOVERY_PENDING');
    }

    // 3rd trustee recovery vote -> REAUTHORIZED!
    const t3 = await loginPrivileged(
      app,
      'trustee',
      fixtures.trustees[2]!.username,
      fixtures.trustees[2]!.password,
      fixtures.trustees[2]!.totpSecret
    );
    const r3 = await t3.agent
      .post(`/api/trustee/incidents/${incidentId}/recovery-vote`)
      .set('X-CSRF-Token', t3.csrfToken)
      .send({ decision: 'reauthorize' })
      .expect(200);
    expect(r3.body.paperState).toBe('REAUTHORIZED');

    // Student 2 (verified session) can now obtain a fresh token & read the paper cleanly after 3-of-5 recovery
    const freshTok = await student2.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student2.csrfToken)
      .send({})
      .expect(200);
    await student2.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student2.csrfToken)
      .send({ accessToken: freshTok.body.accessToken })
      .expect(200);
  });

  it('10. Confirmed compromise marks version compromised (preserving evidence) and replacement paper requires fresh 3-of-5 approval', async () => {
    await authorizePaperWith3Trustees(app, fixtures);

    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );
    const lockRes = await admin.agent
      .post('/api/admin/security/lockdown')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, reason: 'Confirmed leak of v1 paper' })
      .expect(201);
    const incidentId = lockRes.body.incidentId as string;

    await admin.agent
      .post(`/api/admin/security/incidents/${incidentId}/request-recovery`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ outcomeSummary: 'Confirmed leak; recommend replacing paper.' })
      .expect(200);

    // 3 trustees vote replace_compromised
    for (let i = 0; i < 3; i++) {
      const t = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[i]!.username,
        fixtures.trustees[i]!.password,
        fixtures.trustees[i]!.totpSecret
      );
      await t.agent
        .post(`/api/trustee/incidents/${incidentId}/recovery-vote`)
        .set('X-CSRF-Token', t.csrfToken)
        .send({ decision: 'replace_compromised' })
        .expect(200);
    }

    // Seal replacement paper v2 -> old v1 .enc file is STILL preserved on disk, v2 starts unapproved!
    const v1Row = services.db
      .prepare('SELECT storage_filename, compromised_at FROM paper_versions WHERE id = ?')
      .get(fixtures.paperVersionId) as { storage_filename: string; compromised_at: string | null };
    expect(v1Row.compromised_at).not.toBeNull();
    expect(fs.existsSync(path.join(config.paperStorageDir, v1Row.storage_filename))).toBe(true);

    const v2 = services.paperService.uploadEncryptedPaperVersion({
      examId: fixtures.examId,
      actorUserId: 'pipeline',
      actorRole: 'pipeline',
      payload: {
        title: 'CS-401 Replacement Paper v2',
        subject: 'CS',
        instructions: ['Replacement version'],
        questions: [{ id: 'Q1', prompt: 'Fresh security question', marks: 25 }],
      },
    });
    expect(v2.versionNumber).toBe(2);
    expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(false);

    // Create new release request for v2 -> requires 3 fresh approvals
    const newReqRes = await admin.agent
      .post('/api/admin/release-requests')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, sessionIdentifier: 'RECOVERY-SESSION-V2' })
      .expect(201);

    for (let i = 0; i < 2; i++) {
      const t = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[i]!.username,
        fixtures.trustees[i]!.password,
        fixtures.trustees[i]!.totpSecret
      );
      await t.agent
        .post(`/api/trustee/release-requests/${newReqRes.body.id}/vote`)
        .set('X-CSRF-Token', t.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);
    }
    expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(false);

    const t3 = await loginPrivileged(
      app,
      'trustee',
      fixtures.trustees[2]!.username,
      fixtures.trustees[2]!.password,
      fixtures.trustees[2]!.totpSecret
    );
    await t3.agent
      .post(`/api/trustee/release-requests/${newReqRes.body.id}/vote`)
      .set('X-CSRF-Token', t3.csrfToken)
      .send({ decision: 'approve' })
      .expect(200);
    expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(true);
  });

  it('11. Paper detection traces forensic watermark codes & SHA-256 fingerprints without exposing plaintext and can trigger lockdown', async () => {
    await authorizePaperWith3Trustees(app, fixtures);

    const student = await loginStudentWithOtp(
      app,
      fixtures.students.s101.regNo,
      fixtures.students.s101.password
    );
    const tokenRes = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(200);

    const paperRes = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tokenRes.body.accessToken })
      .expect(200);

    const leakedForensicCode = paperRes.body.paper.questions[0].forensicCode as string;

    // Non-admin (student) cannot call paper detection endpoint
    await student.agent
      .post('/api/admin/security/detect-paper')
      .set('X-CSRF-Token', student.csrfToken)
      .send({ query: leakedForensicCode })
      .expect(403);

    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );

    // 1. Forensic watermark attribution (returns student + centre metadata ONLY, zero paper text)
    const wmDetect = await admin.agent
      .post('/api/admin/security/detect-paper')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ query: leakedForensicCode })
      .expect(200);
    expect(wmDetect.body.matched).toBe(true);
    expect(wmDetect.body.matchType).toBe('forensic_watermark');
    expect(wmDetect.body.attribution.registrationNumber).toBe(fixtures.students.s101.regNo);
    expect(wmDetect.body.attribution.centreCode).toBe('101');
    expect(JSON.stringify(wmDetect.body)).not.toContain('AES-256-GCM requires a unique');

    // 2. SHA-256 fingerprint match + automatic lockdown on confirmed compromise
    const hashDetect = await admin.agent
      .post('/api/admin/security/detect-paper')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ query: fixtures.paperSha256, triggerLockdownOnMatch: true })
      .expect(200);
    expect(hashDetect.body.matched).toBe(true);
    expect(hashDetect.body.matchType).toBe('plaintext_sha256');
    expect(hashDetect.body.lockdownTriggered).toBe(true);
    expect(services.lockdownService.getPaperLockState(fixtures.examId)?.lifecycleState).toBe('LOCKDOWN');
  });
});
