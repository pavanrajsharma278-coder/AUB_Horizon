import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import * as OTPAuth from 'otpauth';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadConfig, type AppConfig } from '../src/config/env.js';
import { applyMigrations, openDatabase, runInTransaction } from '../src/db/database.js';
import { seedDatabase, type SeededFixtures } from '../src/db/seed.js';
import { buildServices, createApp, type AppServices } from '../src/app.js';
import {
  OFFLINE_RELEASE_MAX_BYTES,
  OFFLINE_RELEASE_RAW_BYTES,
  encodeAndSignOfflineRelease,
  encryptStringAtRest,
  verifyOfflineReleasePayload,
} from '../src/crypto/cryptoService.js';
import { executeOfflineReleaseStandalone } from '../src/modules/offline/offlineReleaseService.js';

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

describe('Major Scale Update: 500 Centres, 3,375 Bank / 3,000 Approved, 90-Q Paper Gen & <=200B Offline Release', () => {
  let tmpDir: string;
  let config: AppConfig;
  let services: AppServices;
  let app: ReturnType<typeof createApp>;
  let fixtures: SeededFixtures;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exam-scale-test-'));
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
    app = createApp(services, { authRateLimitMax: 500 });
  });

  afterEach(() => {
    services.db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('1. Supports 500 centres with exact 100 OFFLINE_CAPABLE (20%) / 400 ONLINE split and enforces hard caps', async () => {
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );

    // Seed creates 3 ONLINE centres already (101, 102, 103). Add 497 centres (100 offline-capable + 397 online => total 500, offline 100, online 400).
    const batch = [];
    for (let i = 1; i <= 497; i++) {
      batch.push({
        code: `CTR-${String(i + 200).padStart(4, '0')}`,
        name: `Examination Centre ${i + 200}`,
        location: `Zone ${(i % 10) + 1}`,
        connectivityMode: i <= 100 ? ('OFFLINE_CAPABLE' as const) : ('ONLINE' as const),
        assignedExamId: fixtures.examId,
      });
    }

    const res = await admin.agent
      .post('/api/admin/centres/batch')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ centres: batch })
      .expect(201);

    expect(res.body.count).toBe(497);
    expect(res.body.summary.totalCentres).toBe(500);
    expect(res.body.summary.offlineCapableCentres).toBe(100);
    expect(res.body.summary.onlineCentres).toBe(400);
    expect(res.body.summary.is500CentreSplitCompliant).toBe(true);

    // 501st centre must be rejected
    await admin.agent
      .post('/api/admin/centres')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ code: 'CTR-9999', name: 'Overflow Centre', location: 'Nowhere' })
      .expect(409);

    // Converting an ONLINE centre to OFFLINE_CAPABLE when 100 offline centres already exist must fail
    await admin.agent
      .patch(`/api/admin/centres/${fixtures.centres.c101}/connectivity`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ connectivityMode: 'OFFLINE_CAPABLE' })
      .expect(409);
  });

  it('2. Supports 45 independent setters, 75-submission limit (3,375 total), 3,000+ approved bank, setter isolation, and validated 90-Q paper generation', async () => {
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );

    const topicRes = await admin.agent
      .post('/api/admin/topics/init')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({})
      .expect(201);
    const topics = topicRes.body.topics as Array<{ id: string; topic_number: number }>;
    expect(topics.length).toBe(10);

    // Create 45 independent setter accounts
    const setters: Array<{ setterId: string; userId: string; username: string; password: string }> = [];
    for (let s = 1; s <= 45; s++) {
      const username = `setter_${String(s).padStart(2, '0')}`;
      const password = `SetterPass#${String(s).padStart(2, '0')}!2026`;
      const created = await services.questionBankService.registerSetter({
        username,
        fullName: `Independent Setter ${s}`,
        phoneE164: `+91987654${String(1000 + s)}`,
        password,
        setterCode: `SET-${String(s).padStart(2, '0')}`,
        subjectSpecialty: 'Computer Science',
        actorUserId: fixtures.admin.userId,
        actorRole: 'admin',
      });
      setters.push({ setterId: created.setterId, userId: created.userId, username, password });
    }

    // 46th setter must be rejected
    await expect(
      services.questionBankService.registerSetter({
        username: 'setter_46',
        fullName: 'Overflow Setter',
        phoneE164: '+919876549999',
        password: 'OverflowPassword#2026',
        setterCode: 'SET-46',
        subjectSpecialty: 'Security',
        actorUserId: fixtures.admin.userId,
        actorRole: 'admin',
      })
    ).rejects.toThrow(/45/);

    // Log in as setter 1 and setter 2 via API to verify HTTP submission & cross-setter / self-approval protection
    const setter1Agent = request.agent(app);
    const s1Login = await setter1Agent
      .post('/api/auth/setter/login')
      .send({ identifier: setters[0]!.username, password: setters[0]!.password })
      .expect(200);
    const s1Sub = await setter1Agent
      .post('/api/setter/questions')
      .set('X-CSRF-Token', s1Login.body.csrfToken)
      .send({
        topicId: topics[0]!.id,
        questionText: 'What is the time complexity of binary search on a sorted array?',
        optionA: 'O(1)',
        optionB: 'O(log n)',
        optionC: 'O(n)',
        optionD: 'O(n log n)',
        correctAnswer: 'B',
        difficulty: 'easy',
        marks: 1,
      })
      .expect(201);

    const setter2Agent = request.agent(app);
    const s2Login = await setter2Agent
      .post('/api/auth/setter/login')
      .send({ identifier: setters[1]!.username, password: setters[1]!.password })
      .expect(200);

    // Setter 2 must NOT edit Setter 1's submission
    await setter2Agent
      .put(`/api/setter/questions/${s1Sub.body.questionId}`)
      .set('X-CSRF-Token', s2Login.body.csrfToken)
      .send({
        questionText: 'Tampered question text attempt by another setter',
        optionA: 'A',
        optionB: 'B',
        optionC: 'C',
        optionD: 'D',
        correctAnswer: 'A',
        difficulty: 'hard',
      })
      .expect(403);

    // Self-approval check at service level & RBAC block on HTTP admin review route
    await setter1Agent
      .post(`/api/admin/questions/${s1Sub.body.questionId}/review`)
      .set('X-CSRF-Token', s1Login.body.csrfToken)
      .send({ decision: 'approved' })
      .expect(403);
    expect(() =>
      services.questionBankService.reviewQuestion({
        questionId: s1Sub.body.questionId,
        decision: 'approved',
        actorUserId: setters[0]!.userId,
        actorRole: 'setter',
      })
    ).toThrow(/cannot approve/i);

    // Populate remaining 3,374 submissions across the 45 setters (exact 75 each => 3,375 total),
    // with 3,060 approved (evenly across 10 topics), plus submitted/rejected/archived statuses tracked separately.
    const encryptedAns = encryptStringAtRest('A', config.paperKek);
    const now = new Date().toISOString();
    let globalIdx = 0;
    let approvedCounter = 0;

    runInTransaction(services.db, () => {
      const stmt = services.db.prepare(
        `INSERT INTO question_bank (
          id, question_code, topic_id, setter_id, question_text,
          option_a, option_b, option_c, option_d, correct_answer_enc,
          marks, difficulty, approval_status, reviewed_by, reviewed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`
      );
      for (let sIdx = 0; sIdx < setters.length; sIdx++) {
        const startCount = sIdx === 0 ? 1 : 0; // Setter 1 already submitted 1 question via HTTP
        for (let q = startCount; q < 75; q++) {
          globalIdx++;
          const topic = topics[globalIdx % 10]!;
          let status: 'approved' | 'submitted' | 'rejected' | 'archived';
          if (approvedCounter < 3060) {
            status = 'approved';
            approvedCounter++;
          } else if (globalIdx % 3 === 0) {
            status = 'rejected';
          } else if (globalIdx % 3 === 1) {
            status = 'archived';
          } else {
            status = 'submitted';
          }
          stmt.run(
            crypto.randomUUID(),
            `QBK-${String(globalIdx).padStart(5, '0')}`,
            topic.id,
            setters[sIdx]!.setterId,
            `Verified question #${globalIdx} for topic ${topic.topic_number}`,
            'Opt A',
            'Opt B',
            'Opt C',
            'Opt D',
            encryptedAns,
            'medium',
            status,
            status === 'submitted' ? null : fixtures.admin.userId,
            status === 'submitted' ? null : now,
            now,
            now
          );
        }
      }
    });

    // 76th submission by setter 1 must be rejected
    await setter1Agent
      .post('/api/setter/questions')
      .set('X-CSRF-Token', s1Login.body.csrfToken)
      .send({
        topicId: topics[0]!.id,
        questionText: '76th question attempt beyond setter quota',
        optionA: '1',
        optionB: '2',
        optionC: '3',
        optionD: '4',
        correctAnswer: 'A',
        difficulty: 'easy',
      })
      .expect(409);

    const overviewRes = await admin.agent.get('/api/admin/question-bank/overview').expect(200);
    expect(overviewRes.body.totalSubmissions).toBe(3375);
    expect(overviewRes.body.approvedCount).toBe(3060);
    expect(overviewRes.body.isApprovedBankTargetMet).toBe(true);
    expect(overviewRes.body.submittedCount).toBeGreaterThan(0);
    expect(overviewRes.body.rejectedCount).toBeGreaterThan(0);
    expect(overviewRes.body.archivedCount).toBeGreaterThan(0);

    // Create a fresh exam and generate a validated 90-question paper enforcing min 3,000 approved bank
    const examRes = await admin.agent
      .post('/api/admin/exams')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({
        examCode: 'SCALE-90Q',
        title: 'National Security & Computing Exam',
        subjectName: 'Computer Science',
        scheduledStart: new Date(Date.now() - 3600_000).toISOString(),
        scheduledEnd: new Date(Date.now() + 7200_000).toISOString(),
        durationMinutes: 90,
      })
      .expect(201);

    const genRes = await admin.agent
      .post('/api/admin/papers/generate')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: examRes.body.id, enforceMinApprovedBankTarget: true })
      .expect(201);

    const report = genRes.body.validationReport;
    expect(report.valid).toBe(true);
    expect(report.totalQuestions).toBe(90);
    expect(report.totalMarks).toBe(90);
    expect(report.distinctTopics).toBe(10);
    expect(report.maxQuestionsByAnySetter).toBeLessThanOrEqual(6);
    expect(report.distinctSetters).toBeGreaterThanOrEqual(15);
    for (const t of topics) {
      expect(report.questionsPerTopic[t.id]).toBe(9);
    }

    // Check negative generation rule: deleting/archiving topic 10 down to 8 approved questions prevents generation
    services.db
      .prepare(
        `UPDATE question_bank SET approval_status = 'archived'
         WHERE topic_id = ? AND id NOT IN (
           SELECT id FROM question_bank WHERE topic_id = ? LIMIT 8
         )`
      )
      .run(topics[9]!.id, topics[9]!.id);
    // Force topic 10 approved count below 9
    const remTopic10 = services.db
      .prepare("SELECT id FROM question_bank WHERE topic_id = ? AND approval_status = 'approved'")
      .all(topics[9]!.id) as Array<{ id: string }>;
    for (let i = 0; i < Math.max(0, remTopic10.length - 8); i++) {
      services.db.prepare("UPDATE question_bank SET approval_status = 'archived' WHERE id = ?").run(remTopic10[i]!.id);
    }
    await admin.agent
      .post('/api/admin/papers/generate')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: examRes.body.id })
      .expect(400);
  });

  it('3. Enforces unique centre credentials, <=200-byte Ed25519 offline release payload, 3-of-5 trustee quorum, replay/revocation/tamper blocking, and offline audit sync', async () => {
    const admin = await loginPrivileged(
      app,
      'admin',
      fixtures.admin.username,
      fixtures.admin.password,
      fixtures.admin.totpSecret
    );

    // Register offline-capable centre + another centre (online stays enforced for existing C-101)
    const offCentre = await admin.agent
      .post('/api/admin/centres')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({
        code: 'C-OFF-001',
        name: 'Remote Offline Centre 1',
        location: 'Mountain Region',
        connectivityMode: 'OFFLINE_CAPABLE',
        assignedExamId: fixtures.examId,
      })
      .expect(201);

    const offCentre2 = await admin.agent
      .post('/api/admin/centres')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({
        code: 'C-OFF-002',
        name: 'Remote Offline Centre 2',
        location: 'Island Region',
        connectivityMode: 'OFFLINE_CAPABLE',
        assignedExamId: fixtures.examId,
      })
      .expect(201);

    // Issue unique centre credentials (never shared across centres)
    const cred1Res = await admin.agent
      .post(`/api/admin/centres/${offCentre.body.id}/credentials`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ ttlHours: 48 })
      .expect(201);
    expect(cred1Res.body.rawSecret).toBeTruthy();
    expect(cred1Res.body.offlineCertB64).toBeTruthy();

    // Ensure rawSecret is never stored in plaintext inside audit_logs
    const auditDump = JSON.stringify(services.audit.listRecent(100, 0));
    expect(auditDump.includes(cred1Res.body.rawSecret)).toBe(false);

    // Cross-centre credential use must fail (online & offline verification)
    await request(app)
      .post('/api/offline/credentials/verify')
      .send({ centreId: offCentre2.body.id, centreSecret: cred1Res.body.rawSecret })
      .expect(403);
    expect(() =>
      services.centreManagementService.verifyCentreCredentialOffline({
        signedCertToken: cred1Res.body.offlineCertB64,
        rawSecret: cred1Res.body.rawSecret,
        expectedCentreId: offCentre2.body.id,
      })
    ).toThrow(/does not belong/);

    // Prepare pre-staged encrypted paper bundle for offline centre before 3-of-5 approvals
    const sealedBundle = services.offlineReleaseService.preparePreStagedEncryptedBundle({
      examId: fixtures.examId,
      centreId: offCentre.body.id,
      centreRawSecret: cred1Res.body.rawSecret,
      actorUserId: fixtures.admin.userId,
      actorRole: 'admin',
    });

    // Trustee 1 and 2 votes alone must NOT permit issuing offline release authorization
    for (let i = 0; i < 2; i++) {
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

    await admin.agent
      .post('/api/admin/offline-releases/issue')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, centreId: offCentre.body.id })
      .expect(403);

    // Trustee 3 completes 3-of-5 quorum
    const t3 = await loginPrivileged(
      app,
      'trustee',
      fixtures.trustees[2]!.username,
      fixtures.trustees[2]!.password,
      fixtures.trustees[2]!.totpSecret
    );
    await t3.agent
      .post(`/api/trustee/release-requests/${fixtures.releaseRequestId}/vote`)
      .set('X-CSRF-Token', t3.csrfToken)
      .send({ decision: 'approve' })
      .expect(200);

    // Online centre 101 cannot receive offline release payload
    await admin.agent
      .post('/api/admin/offline-releases/issue')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, centreId: fixtures.centres.c101 })
      .expect(403);

    // Issue offline release authorization for C-OFF-001 -> verify payload size strictly <= 200 bytes
    const offAuthRes = await admin.agent
      .post('/api/admin/offline-releases/issue')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, centreId: offCentre.body.id, ttlSeconds: 3600 })
      .expect(201);

    const payloadB64u: string = offAuthRes.body.payloadB64u;
    const rawBytesLength: number = offAuthRes.body.rawBytesLength;
    const serializedBytesLength: number = offAuthRes.body.serializedBytesLength;
    expect(rawBytesLength).toBe(OFFLINE_RELEASE_RAW_BYTES); // 137 bytes
    expect(rawBytesLength).toBeLessThanOrEqual(OFFLINE_RELEASE_MAX_BYTES); // <= 200
    expect(serializedBytesLength).toBeLessThanOrEqual(OFFLINE_RELEASE_MAX_BYTES); // 183 <= 200
    expect(Buffer.byteLength(payloadB64u, 'utf8')).toBeLessThanOrEqual(200);

    // Negative payload security checks:
    // a) Altered payload rejected
    const alteredBuf = Buffer.from(payloadB64u, 'base64url');
    alteredBuf[5] = alteredBuf[5]! ^ 0xff;
    expect(() => verifyOfflineReleasePayload(alteredBuf.toString('base64url'), config.ed25519PublicKeyB64)).toThrow(
      /signature/i
    );

    // b) Invalid signature from different keypair rejected
    const rogueKeys = crypto.generateKeyPairSync('ed25519');
    const roguePrivB64 = rogueKeys.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
    const nowSec = Math.floor(Date.now() / 1000);
    const roguePayload = encodeAndSignOfflineRelease(
      {
        examId: fixtures.examId,
        centreId: offCentre.body.id,
        releaseRequestId: fixtures.releaseRequestId,
        paperVersionNumber: 1,
        issuedAt: nowSec - 10,
        expiresAt: nowSec + 300,
        nonceHex: crypto.randomBytes(12).toString('hex'),
      },
      roguePrivB64
    );
    expect(() => verifyOfflineReleasePayload(roguePayload.payloadB64u, config.ed25519PublicKeyB64)).toThrow(/signature/i);

    // c) Expired payload rejected
    const expiredPayload = encodeAndSignOfflineRelease(
      {
        examId: fixtures.examId,
        centreId: offCentre.body.id,
        releaseRequestId: fixtures.releaseRequestId,
        paperVersionNumber: 1,
        issuedAt: nowSec - 600,
        expiresAt: nowSec - 10,
        nonceHex: crypto.randomBytes(12).toString('hex'),
      },
      config.ed25519PrivateKeyB64
    );
    expect(() =>
      verifyOfflineReleasePayload(expiredPayload.payloadB64u, config.ed25519PublicKeyB64, nowSec)
    ).toThrow(/expired/i);

    // d) Different centre cannot use C-OFF-001's payload
    const usedNonces = new Set<string>();
    expect(() =>
      executeOfflineReleaseStandalone({
        publicKeyB64: config.ed25519PublicKeyB64,
        eventSigningPrivateKeyB64: config.ed25519PrivateKeyB64,
        expectedCentreId: offCentre2.body.id,
        expectedExamId: fixtures.examId,
        centreRawSecret: cred1Res.body.rawSecret,
        signedCentreCertB64: cred1Res.body.offlineCertB64,
        releasePayloadB64u: payloadB64u,
        sealedBundle,
        usedNonces,
      })
    ).toThrow();

    // e) Valid disconnected offline execution succeeds & emits signed audit event
    const unlockResult = executeOfflineReleaseStandalone({
      publicKeyB64: config.ed25519PublicKeyB64,
      eventSigningPrivateKeyB64: config.ed25519PrivateKeyB64,
      expectedCentreId: offCentre.body.id,
      expectedExamId: fixtures.examId,
      centreRawSecret: cred1Res.body.rawSecret,
      signedCentreCertB64: cred1Res.body.offlineCertB64,
      releasePayloadB64u: payloadB64u,
      sealedBundle,
      usedNonces,
    });
    expect(unlockResult.paper.questions.length).toBeGreaterThan(0);
    expect(unlockResult.signedAuditEvent.signatureB64u).toBeTruthy();

    // f) Replayed release payload rejected both locally & server-side
    expect(() =>
      executeOfflineReleaseStandalone({
        publicKeyB64: config.ed25519PublicKeyB64,
        eventSigningPrivateKeyB64: config.ed25519PrivateKeyB64,
        expectedCentreId: offCentre.body.id,
        expectedExamId: fixtures.examId,
        centreRawSecret: cred1Res.body.rawSecret,
        signedCentreCertB64: cred1Res.body.offlineCertB64,
        releasePayloadB64u: payloadB64u,
        sealedBundle,
        usedNonces,
      })
    ).toThrow(/Replay/);

    // g) Revoked offline release rejected on both standalone terminal & server gateway
    const secondAuth = await admin.agent
      .post('/api/admin/offline-releases/issue')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ examId: fixtures.examId, centreId: offCentre.body.id })
      .expect(201);
    await admin.agent
      .post(`/api/admin/offline-releases/${secondAuth.body.offlineReleaseAuthId}/revoke`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ reason: 'Test revocation check' })
      .expect(200);
    await request(app)
      .post('/api/offline/release/verify')
      .send({
        centreId: offCentre.body.id,
        examId: fixtures.examId,
        centreSecret: cred1Res.body.rawSecret,
        payloadB64u: secondAuth.body.payloadB64u,
      })
      .expect(403);
    expect(() =>
      executeOfflineReleaseStandalone({
        publicKeyB64: config.ed25519PublicKeyB64,
        eventSigningPrivateKeyB64: config.ed25519PrivateKeyB64,
        expectedCentreId: offCentre.body.id,
        expectedExamId: fixtures.examId,
        centreRawSecret: cred1Res.body.rawSecret,
        signedCentreCertB64: cred1Res.body.offlineCertB64,
        releasePayloadB64u: secondAuth.body.payloadB64u,
        sealedBundle,
        usedNonces: new Set<string>(),
        revokedNonces: new Set([secondAuth.body.nonceHex]),
      })
    ).toThrow(/revoked/);

    // h) Offline audit synchronization: first sync accepted, duplicate event flagged, conflicting nonce flagged
    const sync1 = await request(app)
      .post('/api/offline/audit/sync')
      .send({
        centreId: offCentre.body.id,
        centreSecret: cred1Res.body.rawSecret,
        events: [unlockResult.signedAuditEvent],
      })
      .expect(200);
    expect(sync1.body.acceptedCount).toBe(1);

    const syncDup = await request(app)
      .post('/api/offline/audit/sync')
      .send({
        centreId: offCentre.body.id,
        centreSecret: cred1Res.body.rawSecret,
        events: [unlockResult.signedAuditEvent],
      })
      .expect(200);
    expect(syncDup.body.duplicateCount).toBe(1);

    // Different eventId reusing same consumed nonce triggers conflict detection!
    const conflictingEv = {
      ...unlockResult.signedAuditEvent,
      eventId: crypto.randomUUID(),
    };
    const { signatureB64u: _ignored, ...unsignedConf } = conflictingEv;
    const { signEd25519Payload } = await import('../src/crypto/cryptoService.js');
    conflictingEv.signatureB64u = signEd25519Payload(unsignedConf, config.ed25519PrivateKeyB64);

    const syncConflict = await request(app)
      .post('/api/offline/audit/sync')
      .send({
        centreId: offCentre.body.id,
        centreSecret: cred1Res.body.rawSecret,
        events: [conflictingEv],
      })
      .expect(200);
    expect(syncConflict.body.conflictCount).toBe(1);

    // i) Revoked credential must be rejected
    const credsList = await admin.agent.get(`/api/admin/centre-credentials?centreId=${offCentre.body.id}`).expect(200);
    await admin.agent
      .post(`/api/admin/centre-credentials/${credsList.body.credentials[0].id}/revoke`)
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ reason: 'End-of-test revocation' })
      .expect(200);
    await request(app)
      .post('/api/offline/credentials/verify')
      .send({ centreId: offCentre.body.id, centreSecret: cred1Res.body.rawSecret })
      .expect(403);
  });
});
