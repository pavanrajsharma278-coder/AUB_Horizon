import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import * as OTPAuth from 'otpauth';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadConfig, type AppConfig } from '../src/config/env.js';
import {
  decryptPaperEnvelope,
  encryptPaperEnvelope,
  issueExamAccessToken,
  verifyExamAccessToken,
} from '../src/crypto/cryptoService.js';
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

  if (step1.body.stage === 'mfa_required') {
    const mfaRes = await agent
      .post(`/api/auth/${role}/verify-mfa`)
      .set('X-CSRF-Token', step1.body.csrfToken)
      .send({ totpCode: totpNow(totpSecret) })
      .expect(200);
    return { agent, csrfToken: mfaRes.body.csrfToken as string };
  }
  return { agent, csrfToken: step1.body.csrfToken as string };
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

  expect(step1.body.stage).toBe('otp_required');
  expect(step1.body.delivery.mode).toBe('dev_mock');
  const otp = step1.body.delivery.devMockOtp as string;
  expect(otp).toMatch(/^\d{6}$/);

  const step2 = await agent
    .post('/api/auth/student/verify-otp')
    .set('X-CSRF-Token', step1.body.csrfToken)
    .send({ challengeId: step1.body.challengeId, otpCode: otp })
    .expect(200);

  return {
    agent,
    csrfToken: step2.body.csrfToken as string,
    preOtpCsrf: step1.body.csrfToken as string,
    challengeId: step1.body.challengeId as string,
    otp,
  };
}

describe('Secure Examination Platform — Full Security Suite', () => {
  let tmpDir: string;
  let config: AppConfig;
  let services: AppServices;
  let app: ReturnType<typeof createApp>;
  let fixtures: SeededFixtures;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exam-sec-test-'));
    config = loadConfig({
      NODE_ENV: 'test',
      SQLITE_PATH: ':memory:',
      PAPER_STORAGE_DIR: path.join(tmpDir, 'papers'),
      SMS_PROVIDER: 'mock',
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

  // =========================================================================
  // 1. TRUSTEE QUORUM TESTS (0, 1, 2, 3, 4, 5, duplicates, tamper, expiry)
  // =========================================================================
  describe('3-of-5 Trustee Quorum', () => {
    it('enforces 0, 1, 2 denied and 3, 4, 5 authorized', async () => {
      // 0 approvals
      expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(false);

      // 1 approval -> still denied
      const t1 = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[0]!.username,
        fixtures.trustees[0]!.password,
        fixtures.trustees[0]!.totpSecret
      );
      const v1 = await t1.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t1.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);
      expect(v1.body.approveCount).toBe(1);
      expect(v1.body.status).toBe('pending');
      expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(false);

      // 2 approvals -> still denied
      const t2 = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[1]!.username,
        fixtures.trustees[1]!.password,
        fixtures.trustees[1]!.totpSecret
      );
      const v2 = await t2.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t2.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);
      expect(v2.body.approveCount).toBe(2);
      expect(v2.body.status).toBe('pending');
      expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(false);

      // 3 approvals -> AUTHORIZED!
      const t3 = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[2]!.username,
        fixtures.trustees[2]!.password,
        fixtures.trustees[2]!.totpSecret
      );
      const v3 = await t3.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t3.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);
      expect(v3.body.approveCount).toBe(3);
      expect(v3.body.status).toBe('authorized');
      expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(true);

      // 4th and 5th approvals remain authorized
      const t4 = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[3]!.username,
        fixtures.trustees[3]!.password,
        fixtures.trustees[3]!.totpSecret
      );
      const v4 = await t4.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t4.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);
      expect(v4.body.approveCount).toBe(4);
      expect(v4.body.status).toBe('authorized');

      const t5 = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[4]!.username,
        fixtures.trustees[4]!.password,
        fixtures.trustees[4]!.totpSecret
      );
      const v5 = await t5.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t5.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);
      expect(v5.body.approveCount).toBe(5);
      expect(v5.body.status).toBe('authorized');
    });

    it('rejects duplicate votes by the same trustee and blocks DB vote tampering via triggers', async () => {
      const t1 = await loginPrivileged(
        app,
        'trustee',
        fixtures.trustees[0]!.username,
        fixtures.trustees[0]!.password,
        fixtures.trustees[0]!.totpSecret
      );

      await t1.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t1.csrfToken)
        .send({ decision: 'approve' })
        .expect(200);

      // Duplicate vote attempt
      await t1.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', t1.csrfToken)
        .send({ decision: 'approve' })
        .expect(409);

      // Database-level immutability trigger check
      expect(() => {
        services.db.prepare("UPDATE trustee_votes SET decision = 'reject'").run();
      }).toThrow(/immutable/i);
      expect(() => {
        services.db.prepare('DELETE FROM trustee_votes').run();
      }).toThrow(/cannot be deleted/i);
    });

    it('denies non-trustees and suspended trustees from voting', async () => {
      const admin = await loginPrivileged(
        app,
        'admin',
        fixtures.admin.username,
        fixtures.admin.password,
        fixtures.admin.totpSecret
      );

      // Admin trying to vote as trustee -> 403
      await admin.agent
        .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
        .set('X-CSRF-Token', admin.csrfToken)
        .send({ decision: 'approve' })
        .expect(403);

      // Suspend Trustee 1
      await admin.agent
        .patch(`/api/admin/trustees/${fixtures.trustees[0]!.trusteeId}/status`)
        .set('X-CSRF-Token', admin.csrfToken)
        .send({ status: 'suspended' })
        .expect(200);

      // Suspended trustee cannot log in
      await request(app)
        .post('/api/auth/trustee/login')
        .send({
          identifier: fixtures.trustees[0]!.username,
          password: fixtures.trustees[0]!.password,
        })
        .expect(403);
    });

    it('invalidates prior approvals if the question paper is modified', async () => {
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

      expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(true);

      // Upload modified paper version -> MUST invalidate prior release authorization!
      services.paperService.uploadEncryptedPaperVersion({
        examId: fixtures.examId,
        actorUserId: 'pipeline',
        actorRole: 'pipeline',
        payload: {
          title: 'Modified Paper v2',
          subject: 'CS',
          instructions: ['New'],
          questions: [{ id: 'Q1', prompt: 'Updated prompt', marks: 20 }],
        },
      });

      const checkAfter = services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId);
      expect(checkAfter.authorized).toBe(false);
    });

    it('rejects votes on expired release requests', () => {
      const futureTime = new Date(Date.now() + 10 * 60 * 60 * 1000);
      expect(() =>
        services.trusteeService.castVote({
          releaseRequestId: fixtures.releaseRequestId,
          trusteeUserId: fixtures.trustees[0]!.userId,
          decision: 'approve',
          now: futureTime,
        })
      ).toThrow(/expired/i);
    });
  });

  // =========================================================================
  // 2. STUDENT AUTHENTICATION & SMS OTP SECURITY
  // =========================================================================
  describe('Student Authentication & SMS OTP', () => {
    it('accepts valid password + OTP, and rejects wrong password, wrong OTP, expired OTP, reused OTP, and excessive attempts', async () => {
      // Wrong password
      await request(app)
        .post('/api/auth/student/login')
        .send({ identifier: fixtures.students.s101.regNo, password: 'WrongPassword!' })
        .expect(401);

      // Correct password -> issues OTP
      const agent = request.agent(app);
      const loginRes = await agent
        .post('/api/auth/student/login')
        .send({ identifier: fixtures.students.s101.phone, password: fixtures.students.s101.password })
        .expect(200);

      // Attempting to access dashboard BEFORE verifying OTP -> denied 403
      await agent.get('/api/student/dashboard').expect(403);

      const csrf = loginRes.body.csrfToken as string;
      const challengeId = loginRes.body.challengeId as string;
      const realOtp = loginRes.body.delivery.devMockOtp as string;
      const wrongOtp = realOtp === '000000' ? '111111' : '000000';

      // Wrong OTP
      await agent
        .post('/api/auth/student/verify-otp')
        .set('X-CSRF-Token', csrf)
        .send({ challengeId, otpCode: wrongOtp })
        .expect(401);

      // Valid OTP -> succeeds
      const verifyRes = await agent
        .post('/api/auth/student/verify-otp')
        .set('X-CSRF-Token', csrf)
        .send({ challengeId, otpCode: realOtp })
        .expect(200);
      expect(verifyRes.body.authenticated).toBe(true);

      // Dashboard accessible after OTP
      await agent.get('/api/student/dashboard').expect(200);

      // Replay same OTP -> denied 401
      await agent
        .post('/api/auth/student/verify-otp')
        .set('X-CSRF-Token', verifyRes.body.csrfToken)
        .send({ challengeId, otpCode: realOtp })
        .expect(401);
    });

    it('throttles/locks out excessive failed OTP attempts and rejects expired OTP', async () => {
      const agent = request.agent(app);
      const loginRes = await agent
        .post('/api/auth/student/login')
        .send({ identifier: fixtures.students.s102.regNo, password: fixtures.students.s102.password })
        .expect(200);

      const csrf = loginRes.body.csrfToken as string;
      const challengeId = loginRes.body.challengeId as string;
      const realOtp = loginRes.body.delivery.devMockOtp as string;
      const wrongOtp = realOtp === '000000' ? '111111' : '000000';

      // 4 bad attempts -> 401, 5th bad attempt -> 429
      for (let i = 0; i < 4; i++) {
        await agent
          .post('/api/auth/student/verify-otp')
          .set('X-CSRF-Token', csrf)
          .send({ challengeId, otpCode: wrongOtp })
          .expect(401);
      }
      await agent
        .post('/api/auth/student/verify-otp')
        .set('X-CSRF-Token', csrf)
        .send({ challengeId, otpCode: wrongOtp })
        .expect(429);

      // Direct unit test of expired OTP
      const future = new Date(Date.now() + 20 * 60 * 1000);
      expect(() =>
        services.otpService.verifyChallenge({
          challengeId,
          userId: fixtures.students.s102.userId,
          actorRole: 'student',
          purpose: 'login',
          otpCode: realOtp,
          now: future,
        })
      ).toThrow(/used|expired/i);
    });

    it('forbids mock SMS mode in production and reports unconfigured SMS cleanly', async () => {
      expect(() =>
        loadConfig({
          NODE_ENV: 'production',
          SMS_PROVIDER: 'mock',
          SESSION_SECRET: 'a'.repeat(64),
          PAPER_KEK_HEX: 'b'.repeat(64),
          OTP_HMAC_SECRET: 'c'.repeat(64),
          MFA_ENC_KEY_HEX: 'd'.repeat(64),
          ED25519_PRIVATE_KEY_B64: 'dummy',
          ED25519_PUBLIC_KEY_B64: 'dummy',
        })
      ).toThrow(/forbidden in production/i);

      const unconfiguredCfg = loadConfig({ NODE_ENV: 'test', SQLITE_PATH: ':memory:', SMS_PROVIDER: 'none' });
      const unconfServices = buildServices(services.db, unconfiguredCfg);
      const unconfApp = createApp(unconfServices, { authRateLimitMax: 100 });

      const res = await request(unconfApp)
        .post('/api/auth/student/login')
        .send({ identifier: fixtures.students.s101.regNo, password: fixtures.students.s101.password })
        .expect(503);
      expect(res.body.smsMode).toBe('unconfigured');
    });
  });

  // =========================================================================
  // 3. CENTRE ISOLATION
  // =========================================================================
  describe('Centre Isolation', () => {
    it('prevents Centre 101 conductor from accessing Centre 102 student attendance or reporting', async () => {
      const cond101 = request.agent(app);
      const login101 = await cond101
        .post('/api/auth/conductor/login')
        .send({
          identifier: fixtures.conductors.c101.username,
          password: fixtures.conductors.c101.password,
        })
        .expect(200);

      const dash101 = await cond101.get('/api/conductor/dashboard').expect(200);
      expect(dash101.body.centre.code).toBe('101');
      // Only Centre 101 student is returned
      expect(dash101.body.students).toHaveLength(1);
      expect(dash101.body.students[0].registration_number).toBe('REG-101-001');

      // Lookup Centre 102 student assignment ID from DB and attempt cross-centre IDOR
      const s102Assignment = services.db
        .prepare('SELECT id FROM student_exam_assignments WHERE student_user_id = ?')
        .get(fixtures.students.s102.userId) as { id: string };

      await cond101
        .post('/api/conductor/attendance')
        .set('X-CSRF-Token', login101.body.csrfToken)
        .send({ assignmentId: s102Assignment.id, status: 'present' })
        .expect(403);

      // Conductor 101 trying to report on Centre 102 student -> 403
      await cond101
        .post('/api/conductor/reports')
        .set('X-CSRF-Token', login101.body.csrfToken)
        .send({
          examId: fixtures.examId,
          studentUserId: fixtures.students.s102.userId,
          severity: 'high',
          description: 'Cross-centre tampering probe',
        })
        .expect(403);
    });
  });

  // =========================================================================
  // 4. PAPER CONFIDENTIALITY & ACCESS CONTROL
  // =========================================================================
  describe('Paper Confidentiality & Controlled Student Release', () => {
    it('denies admin, conductor, unauthenticated, and pre-release student; permits student ONLY after 3-of-5 release', async () => {
      // Unauthenticated -> 401
      await request(app).post(`/api/student/exams/${fixtures.examId}/access-token`).send({}).expect(401);

      // Admin -> 403 on student paper routes & /api/papers
      const admin = await loginPrivileged(
        app,
        'admin',
        fixtures.admin.username,
        fixtures.admin.password,
        fixtures.admin.totpSecret
      );
      await admin.agent
        .post(`/api/student/exams/${fixtures.examId}/access-token`)
        .set('X-CSRF-Token', admin.csrfToken)
        .send({})
        .expect(403);
      await admin.agent.get('/api/papers/secret').expect(403);

      // Conductor -> 403 on student paper routes & /api/papers
      const cond = request.agent(app);
      const condLogin = await cond
        .post('/api/auth/conductor/login')
        .send({
          identifier: fixtures.conductors.c101.username,
          password: fixtures.conductors.c101.password,
        })
        .expect(200);
      await cond
        .post(`/api/student/exams/${fixtures.examId}/access-token`)
        .set('X-CSRF-Token', condLogin.body.csrfToken)
        .send({})
        .expect(403);
      await cond.get('/api/papers/secret').expect(403);

      // Student BEFORE 3-of-5 release -> 403
      const student = await loginStudentWithOtp(
        app,
        fixtures.students.s101.regNo,
        fixtures.students.s101.password
      );
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/access-token`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({})
        .expect(403);

      // Authorize 3-of-5 quorum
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

      // Student AFTER 3-of-5 release -> permitted!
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

      expect(paperRes.body.paper.title).toContain('CS-401');
      expect(paperRes.body.watermark.registrationNumber).toBe(fixtures.students.s101.regNo);
      expect(paperRes.body.watermark.watermarkTag).toBe(tokenRes.body.watermarkTag);

      // Replaying the single-use Ed25519 exam access token -> DENIED 401!
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/paper`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({ accessToken: tokenRes.body.accessToken })
        .expect(401);
    });
  });

  // =========================================================================
  // 5. CRYPTOGRAPHY (Ed25519 signature, expiration, revocation, AES-GCM tamper)
  // =========================================================================
  describe('Cryptography & Token Integrity', () => {
    it('rejects tampered/expired/revoked Ed25519 tokens and detects AES-256-GCM paper tampering', async () => {
      // Authorize release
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

      // Tamper Ed25519 token signature
      const parts = (tokenRes.body.accessToken as string).split('.');
      const tamperedToken = `${parts[0]}.${parts[1]}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`;
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/paper`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({ accessToken: tamperedToken })
        .expect(401);

      // Expired Ed25519 token
      const expiredToken = issueExamAccessToken(
        {
          jti: tokenRes.body.jti,
          sub: fixtures.students.s101.userId,
          examId: fixtures.examId,
          centreId: fixtures.centres.c101,
          paperVersionId: fixtures.paperVersionId,
          sessionId: 'any',
          watermarkTag: 'WM',
          iat: 1000,
          exp: 1060,
        },
        config.ed25519PrivateKeyB64
      );
      expect(() => verifyExamAccessToken(expiredToken, config.ed25519PublicKeyB64, 2000)).toThrow(
        /expired/i
      );

      // Revoked token
      services.studentService.revokeAccessToken(tokenRes.body.jti, fixtures.admin.userId, 'admin');
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/paper`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({ accessToken: tokenRes.body.accessToken })
        .expect(401);

      // AES-256-GCM ciphertext tampering detection
      const env = encryptPaperEnvelope(Buffer.from('secret paper'), config.paperKek, {
        paperId: 'p1',
        versionNumber: 1,
      });
      env.ciphertext[0] = (env.ciphertext[0] ?? 0) ^ 0xff;
      expect(() => decryptPaperEnvelope(env, config.paperKek, { paperId: 'p1', versionNumber: 1 })).toThrow();

      // Audit hash chain integrity verification
      expect(services.audit.verifyChain().valid).toBe(true);
    });
  });

  // =========================================================================
  // 6. WEB SECURITY (SQLi, CSRF, XSS, Session Fixation, Path Traversal, Rate Limit)
  // =========================================================================
  describe('Web Security Controls', () => {
    it('blocks SQL injection, CSRF attacks, session fixation, path traversal, and enforces rate limiting', async () => {
      // SQL injection attempt on login
      await request(app)
        .post('/api/auth/admin/login')
        .send({ identifier: "' OR '1'='1", password: "' OR '1'='1" })
        .expect(401);

      // CSRF missing token on state-changing endpoint -> 403
      const student = await loginStudentWithOtp(
        app,
        fixtures.students.s101.regNo,
        fixtures.students.s101.password
      );
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/access-token`)
        .send({})
        .expect(403);

      // CSRF invalid Origin header -> 403
      await student.agent
        .post(`/api/student/exams/${fixtures.examId}/access-token`)
        .set('Origin', 'https://evil.example.com')
        .set('X-CSRF-Token', student.csrfToken)
        .send({})
        .expect(403);

      // Session fixation check: pre-OTP session token must NOT remain valid after verify-otp
      const agentFix = request.agent(app);
      const step1 = await agentFix
        .post('/api/auth/student/login')
        .send({ identifier: fixtures.students.s101.regNo, password: fixtures.students.s101.password })
        .expect(200);
      const preAuthCookie = step1.headers['set-cookie']?.[0];
      await agentFix
        .post('/api/auth/student/verify-otp')
        .set('X-CSRF-Token', step1.body.csrfToken)
        .send({ challengeId: step1.body.challengeId, otpCode: step1.body.delivery.devMockOtp })
        .expect(200);
      // Old pre-auth cookie was revoked on session regeneration
      await request(app).get('/api/auth/me').set('Cookie', preAuthCookie!).expect(401);

      // Security headers (Helmet CSP + X-Content-Type-Options)
      const health = await request(app).get('/api/health').expect(200);
      expect(health.headers['x-content-type-options']).toBe('nosniff');
      expect(health.headers['content-security-policy']).toContain("default-src 'self'");

      // Path traversal check on PaperService blob resolver
      expect(() =>
        (services.paperService as unknown as { resolveSafeBlobPath: (s: string) => string }).resolveSafeBlobPath(
          '../../etc/passwd'
        )
      ).toThrow();

      // Rate limiting check (tight app instance)
      const tightApp = createApp(services, { authRateLimitMax: 3 });
      await request(tightApp).post('/api/auth/conductor/login').send({ identifier: 'x', password: 'y' });
      await request(tightApp).post('/api/auth/conductor/login').send({ identifier: 'x', password: 'y' });
      await request(tightApp).post('/api/auth/conductor/login').send({ identifier: 'x', password: 'y' });
      await request(tightApp).post('/api/auth/conductor/login').send({ identifier: 'x', password: 'y' }).expect(429);
    });

    it('serves built frontend safely on same origin while blocking /storage and /api/papers', async () => {
      const distDir = path.join(tmpDir, 'dist');
      fs.mkdirSync(distDir, { recursive: true });
      fs.writeFileSync(path.join(distDir, 'index.html'), '<!doctype html><html><body>AegisExam</body></html>');

      const prodCfg = loadConfig({
        NODE_ENV: 'test',
        SQLITE_PATH: ':memory:',
        PAPER_STORAGE_DIR: path.join(tmpDir, 'papers'),
        SMS_PROVIDER: 'mock',
        SERVE_FRONTEND: 'true',
        FRONTEND_DIST_DIR: distDir,
      });
      const prodApp = createApp(buildServices(services.db, prodCfg), { authRateLimitMax: 100 });

      const homeRes = await request(prodApp).get('/').expect(200);
      expect(homeRes.text).toContain('AegisExam');
      await request(prodApp).get('/storage/encrypted_papers/test.enc').expect(403);
      await request(prodApp).get('/api/papers/secret').expect(401);

      const renderOriginCfg = loadConfig({
        NODE_ENV: 'test',
        SQLITE_PATH: ':memory:',
        RENDER_EXTERNAL_URL: 'https://aub-horizon.onrender.com',
      });
      expect(renderOriginCfg.frontendOrigin).toBe('https://aub-horizon.onrender.com');
    });
  });
});
