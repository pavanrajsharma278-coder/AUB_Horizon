import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../config/env.js';
import { encryptStringAtRest, hashPassword } from '../crypto/cryptoService.js';
import { applyMigrations, openDatabase, runInTransaction } from './database.js';
import { buildServices } from '../app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../../..');

function genPass(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(6).toString('base64url')}!9`;
}

async function seedDemo() {
  const config = loadConfig();
  if (config.nodeEnv === 'production') {
    throw new Error('SECURITY REFUSAL: Demo seeding is strictly forbidden when NODE_ENV=production.');
  }

  const resetFlag = process.argv.includes('--reset');
  if (resetFlag && config.sqlitePath !== ':memory:') {
    for (const ext of ['', '-wal', '-shm']) {
      const target = `${config.sqlitePath}${ext}`;
      if (fs.existsSync(target)) fs.unlinkSync(target);
    }
    if (fs.existsSync(config.paperStorageDir)) {
      for (const file of fs.readdirSync(config.paperStorageDir)) {
        if (file !== '.gitkeep') {
          fs.unlinkSync(path.join(config.paperStorageDir, file));
        }
      }
    }
  }

  const db = openDatabase(config.sqlitePath);
  applyMigrations(db);

  const existingUsers = (db.prepare('SELECT COUNT(*) as cnt FROM users').get() as { cnt: number }).cnt;
  if (existingUsers > 0) {
    console.log('Database already contains data. Run with `-- --reset` to wipe and re-seed demo data.');
    db.close();
    return;
  }

  const services = buildServices(db, config);
  const now = new Date();
  const nowIso = now.toISOString();
  const startTime = Date.now();

  console.log('Seeding local hackathon demo dataset (500 centres, 45 setters, 3,375 questions, 5 trustees)...');

  // 1. Create Admin with TOTP MFA
  const adminId = crypto.randomUUID();
  const adminPassword = genPass('Adm');
  const adminHash = await hashPassword(adminPassword);
  db.prepare(
    `INSERT INTO users (id, role, username, full_name, email, phone_e164, phone_verified, password_hash, mfa_enabled, status, created_at, updated_at)
     VALUES (?, 'admin', 'admin.root', 'Chief Exam Controller', 'admin@aegisexam.local', '+919900000001', 1, ?, 1, 'active', ?, ?)`
  ).run(adminId, adminHash, nowIso, nowIso);
  const adminTotp = services.authService.provisionMfaForUser(adminId, 'admin.root');
  db.prepare(
    `INSERT OR REPLACE INTO system_policies (key, value_json, updated_by, updated_at)
     VALUES ('admin_bootstrap_completed', ?, ?, ?)`
  ).run(JSON.stringify({ completedAt: nowIso, adminUserId: adminId }), adminId, nowIso);

  // 2. Create 2 Examinations (one pending trustee quorum, one ready/released for instant student demo)
  const examStart = new Date(now.getTime() - 30 * 60 * 1000).toISOString();
  const examEnd = new Date(now.getTime() + 180 * 60 * 1000).toISOString();

  const examPending = services.adminService.createExamination({
    examCode: 'CS-401-SEC',
    title: 'Applied Cryptography & Systems Security',
    subjectName: 'Computer Science & Security',
    scheduledStart: examStart,
    scheduledEnd: examEnd,
    durationMinutes: 90,
    rules: {
      singleSessionOnly: true,
      autoSaveIntervalSeconds: 15,
      watermarkTrackingEnabled: true,
    },
    actorUserId: adminId,
  });

  const examLive = services.adminService.createExamination({
    examCode: 'NET-402-LIVE',
    title: 'Network Defence & Distributed Systems',
    subjectName: 'Computer Science & Networks',
    scheduledStart: examStart,
    scheduledEnd: examEnd,
    durationMinutes: 60,
    rules: {
      singleSessionOnly: true,
      autoSaveIntervalSeconds: 15,
      watermarkTrackingEnabled: true,
    },
    actorUserId: adminId,
  });

  // 3. Create 500 Centres: exact 100 OFFLINE_CAPABLE (20%) + 400 ONLINE (80%)
  const centreBatch: Array<{
    code: string;
    name: string;
    location: string;
    connectivityMode: 'ONLINE' | 'OFFLINE_CAPABLE';
    assignedExamId: string;
  }> = [];

  for (let i = 1; i <= 500; i++) {
    const code = i <= 3 ? String(100 + i) : `CTR-${String(i).padStart(4, '0')}`;
    const isOffline = i > 3 && i <= 103; // Exactly 100 offline-capable centres (indices 4..103)
    centreBatch.push({
      code,
      name: i <= 3 ? `Primary Campus Centre ${100 + i}` : `Examination Centre ${i}`,
      location: `Region ${((i - 1) % 20) + 1}, Zone ${((i - 1) % 5) + 1}`,
      connectivityMode: isOffline ? 'OFFLINE_CAPABLE' : 'ONLINE',
      assignedExamId: examPending.id,
    });
  }

  const createdCentres = services.centreManagementService.registerCentresBatch({
    centres: centreBatch,
    actorUserId: adminId,
    actorRole: 'admin',
  });
  const c101 = createdCentres[0]!;
  const c102 = createdCentres[1]!;
  const c103 = createdCentres[2]!;
  const firstOfflineCentre = createdCentres[3]!;

  // Issue sample credential for first offline centre
  const offlineCred = services.centreManagementService.issueCentreCredential({
    centreId: firstOfflineCentre.id,
    ttlHours: 720,
    actorUserId: adminId,
    actorRole: 'admin',
  });

  // 4. Create 5 Independent Trustees with TOTP MFA
  const trustees: Array<{ username: string; password: string; totpSecret: string; slot: number }> = [];
  for (let slot = 1; slot <= 5; slot++) {
    const tUserId = crypto.randomUUID();
    const tId = crypto.randomUUID();
    const username = `trustee.${slot}`;
    const password = genPass(`Tr${slot}`);
    const hash = await hashPassword(password);
    db.prepare(
      `INSERT INTO users (id, role, username, full_name, email, phone_e164, phone_verified, password_hash, mfa_enabled, status, created_at, updated_at)
       VALUES (?, 'trustee', ?, ?, ?, ?, 1, ?, 1, 'active', ?, ?)`
    ).run(
      tUserId,
      username,
      `Independent Trustee ${slot}`,
      `trustee${slot}@aegisexam.local`,
      `+91990000010${slot}`,
      hash,
      nowIso,
      nowIso
    );
    const totp = services.authService.provisionMfaForUser(tUserId, username);
    db.prepare(`INSERT INTO trustees (id, user_id, slot_number, status, created_at) VALUES (?, ?, ?, 'active', ?)`).run(
      tId,
      tUserId,
      slot,
      nowIso
    );
    trustees.push({ username, password, totpSecret: totp.base32Secret, slot });
  }

  // 5. Create Conductors (1 active primary conductor for Centre 101, 1 for Centre 102, and 1 pending first-time setup for Centre 103)
  const cond101Pass = genPass('Cond101');
  const cond101 = await services.adminService.createConductor({
    username: 'conductor.101',
    fullName: 'Invigilator Centre 101',
    phoneRaw: '+919900000201',
    password: cond101Pass,
    centreId: c101.id,
    actorUserId: adminId,
  });

  const cond102Pass = genPass('Cond102');
  const cond102 = await services.adminService.createConductor({
    username: 'conductor.102',
    fullName: 'Invigilator Centre 102',
    phoneRaw: '+919900000202',
    password: cond102Pass,
    centreId: c102.id,
    actorUserId: adminId,
  });

  const cond103Pending = await services.adminService.createConductor({
    username: 'conductor.103',
    fullName: 'Invigilator Centre 103 (Pending Setup)',
    phoneRaw: '+919900000203',
    centreId: c103.id,
    actorUserId: adminId,
  });

  for (const examId of [examPending.id, examLive.id]) {
    services.adminService.assignConductorToExamCentre({
      examId,
      centreId: c101.id,
      conductorUserId: cond101.id,
      actorUserId: adminId,
    });
    services.adminService.assignConductorToExamCentre({
      examId,
      centreId: c102.id,
      conductorUserId: cond102.id,
      actorUserId: adminId,
    });
  }

  // 6. Initialize 10 Topics & 45 Question Setters + 3,375 Questions (3,060 approved)
  const topics = services.questionBankService.ensureDefaultTenTopics(adminId, 'admin');
  const setterPassSample = genPass('Set01');
  const setters: Array<{ setterId: string; userId: string; username: string; setterCode: string; password: string }> = [];

  // Pre-compute one Argon2id hash for setters 2..45 so demo seeding stays fast while remaining valid Argon2id
  const sharedDemoSetterPass = genPass('SetDemo');
  const sharedDemoSetterHash = await hashPassword(sharedDemoSetterPass);
  const setter1Hash = await hashPassword(setterPassSample);

  runInTransaction(db, () => {
    const userStmt = db.prepare(
      `INSERT INTO users (
        id, role, username, full_name, email, phone_e164, phone_verified,
        password_hash, password_setup_required, mfa_enabled, centre_id, status, created_at, updated_at
      ) VALUES (?, 'setter', ?, ?, ?, ?, 1, ?, 0, 0, NULL, 'active', ?, ?)`
    );
    const setterStmt = db.prepare(
      `INSERT INTO question_setters (id, user_id, setter_code, subject_specialty, max_submissions, status, created_at)
       VALUES (?, ?, ?, ?, 75, 'active', ?)`
    );

    for (let s = 1; s <= 45; s++) {
      const userId = crypto.randomUUID();
      const setterId = crypto.randomUUID();
      const username = `setter.${String(s).padStart(2, '0')}`;
      const setterCode = `SET-${String(s).padStart(2, '0')}`;
      const pass = s === 1 ? setterPassSample : sharedDemoSetterPass;
      const hash = s === 1 ? setter1Hash : sharedDemoSetterHash;
      userStmt.run(
        userId,
        username,
        `Question Setter ${s}`,
        `${username}@aegisexam.local`,
        `+91987654${String(1000 + s)}`,
        hash,
        nowIso,
        nowIso
      );
      setterStmt.run(setterId, userId, setterCode, topics[(s - 1) % 10]!.name, nowIso);
      setters.push({ setterId, userId, username, setterCode, password: pass });
    }
  });

  // Insert 3,375 questions (75 per setter), 3,060 approved (306 per topic) + 315 across submitted/rejected/archived
  const encryptedAnswerA = encryptStringAtRest('A', config.paperKek);
  const encryptedAnswerB = encryptStringAtRest('B', config.paperKek);
  const samplePrompts = [
    'Which cryptographic property ensures ciphertext reveals no information about plaintext without the key?',
    'In AES-256-GCM authenticated encryption, what happens if a nonce is reused under the same key?',
    'What is the minimum number of independent trustee approvals required in a 3-of-5 threshold release?',
    'Which hash property prevents an adversary from finding two distinct inputs with the same digest?',
    'Why must examination encryption keys (KEK) be stored separately from the database?',
    'What is the worst-case time complexity of binary search on a sorted array of n items?',
    'Which database isolation mechanism prevents TOCTOU race conditions during concurrent voting?',
    'What prevents cross-site request forgery on state-changing HTTP endpoints?',
    'Why do offline centre payloads use compact Ed25519 binary encoding under 200 bytes?',
    'Which containment action must preserve original ciphertext blobs and audit logs during lockdown?',
  ];

  let qIndex = 0;
  let approvedCount = 0;
  runInTransaction(db, () => {
    const qStmt = db.prepare(
      `INSERT INTO question_bank (
        id, question_code, topic_id, setter_id, question_text,
        option_a, option_b, option_c, option_d, correct_answer_enc,
        marks, difficulty, approval_status, reviewed_by, reviewed_at, review_notes, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`
    );

    const difficulties = ['easy', 'medium', 'hard'] as const;
    for (let sIdx = 0; sIdx < setters.length; sIdx++) {
      // Leave Setter 1 at 70/75 so they can submit new questions live in the demo!
      const limitForSetter = sIdx === 0 ? 70 : 75;
      for (let k = 0; k < limitForSetter; k++) {
        qIndex++;
        const topic = topics[(qIndex - 1) % 10]!;
        let status: 'approved' | 'submitted' | 'rejected' | 'archived';
        if (approvedCount < 3060) {
          status = 'approved';
          approvedCount++;
        } else if (qIndex % 3 === 0) {
          status = 'submitted';
        } else if (qIndex % 3 === 1) {
          status = 'rejected';
        } else {
          status = 'archived';
        }
        const promptBase = samplePrompts[(qIndex - 1) % samplePrompts.length]!;
        const diff = difficulties[qIndex % 3]!;
        qStmt.run(
          crypto.randomUUID(),
          `QBK-${String(qIndex).padStart(5, '0')}`,
          topic.id,
          setters[sIdx]!.setterId,
          `[${topic.code} #${qIndex}] ${promptBase}`,
          'Authenticated encryption & strict isolation',
          'Symmetric ECB chaining without integrity tags',
          'Client-side localStorage authorization check',
          'Shared static credentials across centres',
          qIndex % 2 === 0 ? encryptedAnswerA : encryptedAnswerB,
          diff,
          status,
          status === 'submitted' ? null : adminId,
          status === 'submitted' ? null : nowIso,
          status === 'rejected' ? 'Requires clearer distractor options' : null,
          nowIso,
          nowIso
        );
      }
    }
  });

  // Top up to exact 3,375 submissions using setters 2..6 (5 extra? No, max_submissions = 75! Wait: let's insert 5 questions for a 45-setter cap -> wait 44*75 + 70 = 3370; let's give setter 1 73/75 so 3373 or 75 so exact 3375, and setter 1 can still edit/view!)
  // Actually let's check Part 18: "3,375 sample question submissions. At least 3,000 approved questions".
  // Let's seed all 75 for setter 1 too? Wait: if setter 1 has 75/75, setter 1 hits the 75 cap (great to demonstrate cap enforcement!), OR if we seed 74 for setter 1 and 75 for setters 2..45 that's 3,374. Let's seed exact 75 for all 45 setters = 3,375 submissions, and print that Setter 1 is at 75/75 (and can edit any pending/rejected questions, or Setter 2+ / fresh setter). Wait: let's add the remaining 5 questions to Setter 1 now so total = exact 3,375!
  runInTransaction(db, () => {
    const qStmt = db.prepare(
      `INSERT INTO question_bank (
        id, question_code, topic_id, setter_id, question_text,
        option_a, option_b, option_c, option_d, correct_answer_enc,
        marks, difficulty, approval_status, reviewed_by, reviewed_at, review_notes, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'medium', 'submitted', NULL, NULL, NULL, ?, ?)`
    );
    for (let k = 0; k < 5; k++) {
      qIndex++;
      const topic = topics[k % 10]!;
      qStmt.run(
        crypto.randomUUID(),
        `QBK-${String(qIndex).padStart(5, '0')}`,
        topic.id,
        setters[0]!.setterId,
        `[${topic.code} #${qIndex}] Describe defence-in-depth safeguards for ${topic.name}.`,
        'Multi-layer server validation & cryptographic verification',
        'Single client-side check',
        'Unencrypted storage',
        'Static OTP code',
        encryptedAnswerA,
        nowIso,
        nowIso
      );
    }
  });

  // 7. Generate validated 90-question papers for both examinations
  services.questionBankService.generateExamPaper({
    examId: examPending.id,
    actorUserId: adminId,
    actorRole: 'admin',
    enforceMinApprovedBankTarget: true,
  });

  services.questionBankService.generateExamPaper({
    examId: examLive.id,
    actorUserId: adminId,
    actorRole: 'admin',
    enforceMinApprovedBankTarget: true,
  });

  // Create release requests:
  // - CS-401-SEC: pending (0/3 approvals — ready for live 3-of-5 trustee demo!)
  const pendingRelease = services.trusteeService.createReleaseRequest({
    examId: examPending.id,
    sessionIdentifier: 'MORNING-SESSION-2026',
    expiresInMinutes: 360,
    actorUserId: adminId,
    actorRole: 'admin',
  });

  // - NET-402-LIVE: pre-authorized by 3 trustees so student exam + auto-save + auto-submit works immediately!
  const liveRelease = services.trusteeService.createReleaseRequest({
    examId: examLive.id,
    sessionIdentifier: 'LIVE-DEMO-SESSION-2026',
    expiresInMinutes: 360,
    actorUserId: adminId,
    actorRole: 'admin',
  });
  const trusteeRows = db.prepare('SELECT user_id FROM trustees ORDER BY slot_number ASC LIMIT 3').all() as Array<{
    user_id: string;
  }>;
  for (const tr of trusteeRows) {
    services.trusteeService.castVote({
      releaseRequestId: liveRelease.id,
      trusteeUserId: tr.user_id,
      decision: 'approve',
      comment: 'Pre-authorized for live student examination demo.',
    });
  }

  // 8. Seed 4 Demo Students across Centre 101 and Centre 102
  const demoStudents = [
    { name: 'Aarav Sharma', reg: 'REG-101-001', phone: '+919900001001', centreId: c101.id },
    { name: 'Diya Patel', reg: 'REG-101-002', phone: '+919900001002', centreId: c101.id },
    { name: 'Priya Nair', reg: 'REG-102-001', phone: '+919900001003', centreId: c102.id },
    { name: 'Rohan Verma', reg: 'REG-102-002', phone: '+919900001004', centreId: c102.id },
  ];
  const studentCreds: Array<{ name: string; reg: string; phone: string; password: string; centreCode: string }> = [];
  for (const st of demoStudents) {
    const pw = genPass('Stu');
    const createdStu = await services.authService.registerStudent({
      fullName: st.name,
      registrationNumber: st.reg,
      phoneRaw: st.phone,
      password: pw,
      centreId: st.centreId,
      examId: examLive.id,
      createdByUserId: adminId,
      createdByRole: 'admin',
    });
    // Also assign student to CS-401-SEC
    db.prepare(
      `INSERT INTO student_exam_assignments (id, student_user_id, exam_id, centre_id, attendance_status, created_at)
       VALUES (?, ?, ?, ?, 'pending', ?)`
    ).run(crypto.randomUUID(), createdStu.userId, examPending.id, st.centreId, nowIso);

    studentCreds.push({
      name: st.name,
      reg: st.reg,
      phone: st.phone,
      password: pw,
      centreCode: st.centreId === c101.id ? '101' : '102',
    });
  }

  // Write local gitignored login guide
  const credDoc = `# LOCAL DEMO CREDENTIALS (DEVELOPMENT ONLY — DO NOT COMMIT)

Generated at: ${nowIso}

> **Warning**: These credentials are for local hackathon demonstration only. Never use demo accounts in production and never commit this file to Git.

## Portal URLs (Localhost)

- **Platform Home**: http://localhost:5173
- **Student Portal**: http://localhost:5173/student
- **Conductor Portal**: http://localhost:5173/conductor
- **Independent Trustee Portal**: http://localhost:5173/trustee
- **Question Setter Portal**: http://localhost:5173/setter
- **Administrator Console**: http://localhost:5173/admin

---

## 1. Administrator (TOTP MFA Required)

- **Username / ID**: \`admin.root\`
- **Password**: \`${adminPassword}\`
- **TOTP Base32 Secret**: \`${adminTotp.base32Secret}\`
- **Generate current 6-digit TOTP in PowerShell**:
  \`\`\`powershell
  node -e "const OTPAuth = require('otpauth'); console.log(new OTPAuth.TOTP({ issuer: 'SecureExamPlatform', algorithm: 'SHA1', digits: 6, period: 30, secret: OTPAuth.Secret.fromBase32('${adminTotp.base32Secret}') }).generate())"
  \`\`\`

## 2. Five Independent Trustees (TOTP MFA Required)

| Slot | Trustee ID | Password | TOTP Secret |
|---|---|---|---|
${trustees.map((t) => `| #${t.slot} | \`${t.username}\` | \`${t.password}\` | \`${t.totpSecret}\` |`).join('\n')}

## 3. Examination Centre Conductors

- **Conductor 101 (Active, Centre 101)**: \`conductor.101\` / \`${cond101Pass}\`
- **Conductor 102 (Active, Centre 102)**: \`conductor.102\` / \`${cond102Pass}\`
- **Conductor 103 (First-Time Setup Demo, Centre 103)**:
  - Conductor ID: \`conductor.103\`
  - One-Time Setup Code: \`${cond103Pending.setupCode}\` (Use "First time here? Set up your password" on \`/conductor\`)

## 4. Question Setters (45 Seeded: \`setter.01\` .. \`setter.45\`)

- **Primary Demo Setter (\`SET-01\`)**: \`setter.01\` / \`${setterPassSample}\` (75/75 submissions, 5 pending review that can be edited)
- **Setters \`setter.02\` .. \`setter.45\`**: Password \`${sharedDemoSetterPass}\`

## 5. Students (SMS OTP Required — Dev Mock Mode prints OTP in UI banner)

${studentCreds.map((s) => `- **${s.name}** (Centre ${s.centreCode}): Reg \`${s.reg}\` | Phone \`${s.phone}\` | Password \`${s.password}\``).join('\n')}

## 6. Seeded Scale Summary

- **Centres**: 500 total (100 \`OFFLINE_CAPABLE\`, 400 \`ONLINE\`)
- **Sample Offline Centre**: \`${firstOfflineCentre.code}\` (Credential prefix: \`${offlineCred.rawSecret.slice(0, 10)}...\`)
- **Topics**: 10 (\`TOP-01\` .. \`TOP-10\`)
- **Question Bank**: 3,375 total submissions (3,060 approved across 10 topics)
- **Examinations**:
  - \`NET-402-LIVE\`: 90-question paper generated & **3/5 trustee released** (ready for student exam & auto-save demo)
  - \`CS-401-SEC\`: 90-question paper generated & **pending trustee votes** (\`${pendingRelease.id}\`)

## 7. How to Reset Demo Accounts & Database

\`\`\`powershell
npm run seed:demo -- --reset
\`\`\`
`;

  const outPath = path.join(ROOT_DIR, 'LOCAL_DEMO_CREDENTIALS.md');
  fs.writeFileSync(outPath, credDoc, 'utf8');

  const elapsedMs = Date.now() - startTime;
  console.log(`\nDemo seed completed in ${(elapsedMs / 1000).toFixed(2)}s!`);
  console.log(`- Centres: 500 (100 OFFLINE_CAPABLE, 400 ONLINE)`);
  console.log(`- Topics: ${topics.length} | Setters: ${setters.length} | Questions: 3,375 (3,060 approved)`);
  console.log(`- Admin: admin.root / ${adminPassword} | TOTP: ${adminTotp.base32Secret}`);
  console.log(`- Conductor 101: conductor.101 / ${cond101Pass}`);
  console.log(`- Conductor 103 Setup Code: ${cond103Pending.setupCode}`);
  console.log(`- Student 1: ${studentCreds[0]!.reg} / ${studentCreds[0]!.password}`);
  console.log(`- Full credentials written locally (gitignored) to: ${outPath}`);

  db.close();
}

seedDemo().catch((err) => {
  console.error('Demo seed failed:', err);
  process.exit(1);
});
