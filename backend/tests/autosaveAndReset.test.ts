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
  const step1 = await agent.post(`/api/auth/${role}/login`).send({ identifier, password }).expect(200);
  const mfaRes = await agent
    .post(`/api/auth/${role}/verify-mfa`)
    .set('X-CSRF-Token', step1.body.csrfToken)
    .send({ totpCode: totpNow(totpSecret) })
    .expect(200);
  return { agent, csrfToken: mfaRes.body.csrfToken as string };
}

async function loginStudentWithOtp(app: ReturnType<typeof createApp>, identifier: string, password: string) {
  const agent = request.agent(app);
  const step1 = await agent.post('/api/auth/student/login').send({ identifier, password }).expect(200);
  const step2 = await agent
    .post('/api/auth/student/verify-otp')
    .set('X-CSRF-Token', step1.body.csrfToken)
    .send({ challengeId: step1.body.challengeId, otpCode: step1.body.delivery.devMockOtp })
    .expect(200);
  return { agent, csrfToken: step2.body.csrfToken as string };
}

describe('Auto-Save, Auto-Submit, Setter Setup, Student Password Reset & Profile Controls', () => {
  let tmpDir: string;
  let config: AppConfig;
  let services: AppServices;
  let app: ReturnType<typeof createApp>;
  let fixtures: SeededFixtures;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exam-autosave-test-'));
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
    app = createApp(services, { authRateLimitMax: 300 });
  });

  afterEach(() => {
    services.db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('1. Auto-saves draft answers, recovers state on reconnect, prevents duplicate submit, and enforces DB immutability', async () => {
    // 3 trustees authorize release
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

    const student = await loginStudentWithOtp(app, fixtures.students.s101.regNo, fixtures.students.s101.password);

    const tok1 = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(200);
    const paper1 = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tok1.body.accessToken })
      .expect(200);

    expect(paper1.body.sessionState.serverDeadlineAt).toBeTruthy();

    // Save draft answers + markedForReview
    await student.agent
      .put(`/api/student/exams/${fixtures.examId}/draft`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({
        answers: { Q1: 'To prevent authentication key recovery and keystream reuse' },
        markedForReview: ['Q2'],
        currentQuestionIndex: 1,
      })
      .expect(200);

    // Simulate reconnect (fresh token + re-fetch paper): previously saved draft & original deadline are preserved!
    const tok2 = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(200);
    const paper2 = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tok2.body.accessToken })
      .expect(200);

    expect(paper2.body.sessionState.startedAt).toBe(paper1.body.sessionState.startedAt);
    expect(paper2.body.sessionState.serverDeadlineAt).toBe(paper1.body.sessionState.serverDeadlineAt);
    expect(paper2.body.sessionState.answers.Q1).toBe('To prevent authentication key recovery and keystream reuse');
    expect(paper2.body.sessionState.markedForReview).toEqual(['Q2']);
    expect(paper2.body.sessionState.currentQuestionIndex).toBe(1);

    // Final manual submission
    const sub1 = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/submit`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({
        answers: {
          Q1: 'To prevent authentication key recovery and keystream reuse',
          Q2: 'Threshold quorum requires 3 of 5 independent trustees.',
        },
      })
      .expect(201);
    expect(sub1.body.submissionMode).toBe('manual');
    expect(sub1.body.receiptSha256).toMatch(/^[0-9a-f]{64}$/);

    // Duplicate submission blocked (409)
    await student.agent
      .post(`/api/student/exams/${fixtures.examId}/submit`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ answers: { Q1: 'Changed' } })
      .expect(409);

    // History returns immutable submission
    const hist = await student.agent.get('/api/student/history').expect(200);
    expect(hist.body.history).toHaveLength(1);
    expect(hist.body.history[0].submissionId).toBe(sub1.body.submissionId);

    // Database triggers enforce submission immutability
    expect(() => services.db.prepare("UPDATE exam_submissions SET answers_json = '{}'").run()).toThrow(/immutable/i);
    expect(() => services.db.prepare('DELETE FROM exam_submissions').run()).toThrow(/cannot be deleted/i);
  });

  it('2. Rejects late answers after server deadline and auto-submits previously saved draft answers at expiry', async () => {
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

    const student = await loginStudentWithOtp(app, fixtures.students.s102.regNo, fixtures.students.s102.password);
    const tok = await student.agent
      .post(`/api/student/exams/${fixtures.examId}/access-token`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({})
      .expect(200);
    await student.agent
      .post(`/api/student/exams/${fixtures.examId}/paper`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ accessToken: tok.body.accessToken })
      .expect(200);

    // Save answer BEFORE deadline
    await student.agent
      .put(`/api/student/exams/${fixtures.examId}/draft`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ answers: { Q1: 'Saved before deadline' } })
      .expect(200);

    // Fast-forward server_deadline_at to past (simulating server timer expiry)
    const pastIso = new Date(Date.now() - 5000).toISOString();
    services.db
      .prepare('UPDATE exam_drafts SET server_deadline_at = ? WHERE student_user_id = ?')
      .run(pastIso, fixtures.students.s102.userId);

    // Late draft save MUST be rejected (403) while finalizing ONLY previously saved answers
    await student.agent
      .put(`/api/student/exams/${fixtures.examId}/draft`)
      .set('X-CSRF-Token', student.csrfToken)
      .send({ answers: { Q1: 'Late tampered answer', Q2: 'Late answer 2' } })
      .expect(403);

    const row = services.db
      .prepare('SELECT answers_json, submission_mode, submitted_at FROM exam_submissions WHERE student_user_id = ?')
      .get(fixtures.students.s102.userId) as {
      answers_json: string;
      submission_mode: string;
      submitted_at: string;
    };
    expect(row.submission_mode).toBe('auto_expired');
    expect(row.submitted_at).toBe(pastIso);
    expect(JSON.parse(row.answers_json)).toEqual({ Q1: 'Saved before deadline' });
  });

  it('3. Supports Question Setter single-use setup activation and rejects token reuse', async () => {
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );

    const created = await admin.agent
      .post('/api/admin/setters')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({
        username: 'setter.setup.01',
        fullName: 'Setter Pending Activation',
        phone: '+919900008801',
        setterCode: 'SET-ACT-01',
        subjectSpecialty: 'Cryptography',
      })
      .expect(201);

    expect(created.body.setupCode).toBeTruthy();

    // Cannot log in before activating password
    await request(app)
      .post('/api/auth/setter/login')
      .send({ identifier: 'setter.setup.01', password: 'AnyPassword!2026' })
      .expect(403);

    const newPassword = 'SetterActivated!Pass2026';
    await request(app)
      .post('/api/auth/setter/setup-password')
      .send({
        setterId: 'SET-ACT-01',
        setupCode: created.body.setupCode,
        newPassword,
        confirmPassword: newPassword,
      })
      .expect(200);

    // Replay setup token must fail
    await request(app)
      .post('/api/auth/setter/setup-password')
      .send({
        setterId: 'SET-ACT-01',
        setupCode: created.body.setupCode,
        newPassword: 'AnotherPassword!2026',
        confirmPassword: 'AnotherPassword!2026',
      })
      .expect(401);

    // Setter can now sign in and view profile
    const setterAgent = request.agent(app);
    await setterAgent
      .post('/api/auth/setter/login')
      .send({ identifier: 'setter.setup.01', password: newPassword })
      .expect(200);
    const prof = await setterAgent.get('/api/auth/profile').expect(200);
    expect(prof.body.setterCode).toBe('SET-ACT-01');
  });

  it('4. Supports Student SMS OTP password reset, password change, and enforces RBAC on reports', async () => {
    const resetReq = await request(app)
      .post('/api/auth/student/forgot-password')
      .send({ identifier: fixtures.students.s101.regNo })
      .expect(200);

    const otp = resetReq.body.delivery.devMockOtp as string;
    const nextPass = 'ResetStudentPass!2026';
    await request(app)
      .post('/api/auth/student/reset-password')
      .send({
        identifier: fixtures.students.s101.regNo,
        challengeId: resetReq.body.challengeId,
        otpCode: otp,
        newPassword: nextPass,
        confirmPassword: nextPass,
      })
      .expect(200);

    // OTP replay blocked
    await request(app)
      .post('/api/auth/student/reset-password')
      .send({
        identifier: fixtures.students.s101.regNo,
        challengeId: resetReq.body.challengeId,
        otpCode: otp,
        newPassword: 'AnotherPass!2026',
        confirmPassword: 'AnotherPass!2026',
      })
      .expect(401);

    // Old password fails, new password succeeds
    await request(app)
      .post('/api/auth/student/login')
      .send({ identifier: fixtures.students.s101.regNo, password: fixtures.students.s101.password })
      .expect(401);

    const student = await loginStudentWithOtp(app, fixtures.students.s101.regNo, nextPass);

    // Student cannot access admin reports (RBAC 403)
    await student.agent.get('/api/admin/reports').expect(403);

    // Admin can access reports
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );
    const rep = await admin.agent.get('/api/admin/reports').expect(200);
    expect(rep.body.examSummaries.length).toBeGreaterThanOrEqual(1);

    // Student can change own password via settings
    await student.agent
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', student.csrfToken)
      .send({
        currentPassword: nextPass,
        newPassword: 'ChangedStudentPass!2026',
        confirmPassword: 'ChangedStudentPass!2026',
      })
      .expect(200);
  });

  it('5. Handles concurrent trustee approvals and concurrent duplicate student submissions safely with transaction serialization', async () => {
    // 5 trustees log in and vote concurrently via Promise.all
    const trusteeSessions = await Promise.all(
      fixtures.trustees.map((t) => loginPrivileged(app, 'trustee', t.username, t.password, t.totpSecret))
    );

    const voteStart = performance.now();
    const voteResponses = await Promise.all(
      trusteeSessions.map((ts) =>
        ts.agent
          .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
          .set('X-CSRF-Token', ts.csrfToken)
          .send({ decision: 'approve' })
      )
    );
    const voteDurationMs = performance.now() - voteStart;

    expect(voteResponses.every((r) => r.status === 200)).toBe(true);
    expect(services.trusteeService.verifyAuthorizedReleaseForExam(fixtures.examId).authorized).toBe(true);
    expect(voteDurationMs).toBeLessThan(5000);

    // Concurrent duplicate submission attempts from the same student -> only 1 succeeds (201), duplicate gets 409
    const student = await loginStudentWithOtp(app, fixtures.students.s101.regNo, fixtures.students.s101.password);
    const [subA, subB] = await Promise.all([
      student.agent
        .post(`/api/student/exams/${fixtures.examId}/submit`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({ answers: { Q1: 'Concurrent A' } }),
      student.agent
        .post(`/api/student/exams/${fixtures.examId}/submit`)
        .set('X-CSRF-Token', student.csrfToken)
        .send({ answers: { Q1: 'Concurrent B' } }),
    ]);

    const statuses = [subA.status, subB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([201, 409]);
  });
});
