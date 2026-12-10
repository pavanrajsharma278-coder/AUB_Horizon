import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../config/env.js';
import { loadConfig } from '../config/env.js';
import { hashPassword } from '../crypto/cryptoService.js';
import { applyMigrations, openDatabase } from './database.js';
import { buildServices } from '../app.js';

export interface SeededFixtures {
  centres: { c101: string; c102: string; c103: string };
  admin: { userId: string; username: string; password: string; totpSecret: string };
  trustees: Array<{ trusteeId: string; userId: string; slot: number; username: string; password: string; totpSecret: string }>;
  conductors: {
    c101: { userId: string; username: string; password: string };
    c102: { userId: string; username: string; password: string };
  };
  students: {
    s101: { userId: string; regNo: string; phone: string; password: string; centreId: string };
    s102: { userId: string; regNo: string; phone: string; password: string; centreId: string };
  };
  examId: string;
  paperVersionId: string;
  paperSha256: string;
  releaseRequestId: string;
}

export async function seedDatabase(db: DatabaseSync, config: AppConfig): Promise<SeededFixtures> {
  const services = buildServices(db, config);
  const now = new Date();
  const nowIso = now.toISOString();

  // Create 3 isolated centres: 101, 102, 103
  const c101 = crypto.randomUUID();
  const c102 = crypto.randomUUID();
  const c103 = crypto.randomUUID();

  const insertCentre = db.prepare('INSERT INTO centres (id, code, name, location, created_at) VALUES (?, ?, ?, ?, ?)');
  insertCentre.run(c101, '101', 'Centre 101 - North Campus', 'Block A, North Wing', nowIso);
  insertCentre.run(c102, '102', 'Centre 102 - South Campus', 'Block B, South Wing', nowIso);
  insertCentre.run(c103, '103', 'Centre 103 - East Campus', 'Block C, East Wing', nowIso);

  // Create Admin with TOTP MFA
  const adminId = crypto.randomUUID();
  const adminPassword = 'AdminStrong!Password2026';
  const adminHash = await hashPassword(adminPassword);
  db.prepare(
    `INSERT INTO users (id, role, username, full_name, phone_e164, phone_verified, password_hash, mfa_enabled, status, created_at, updated_at)
     VALUES (?, 'admin', 'admin.root', 'Chief Exam Controller', '+919900000001', 1, ?, 1, 'active', ?, ?)`
  ).run(adminId, adminHash, nowIso, nowIso);
  const adminTotp = services.authService.provisionMfaForUser(adminId, 'admin.root');

  // Create 5 Independent Trustees (Slots 1..5) with TOTP MFA
  const trustees: SeededFixtures['trustees'] = [];
  for (let slot = 1; slot <= 5; slot++) {
    const tUserId = crypto.randomUUID();
    const tId = crypto.randomUUID();
    const username = `trustee.${slot}`;
    const password = `Trustee${slot}!StrongPass2026`;
    const hash = await hashPassword(password);
    db.prepare(
      `INSERT INTO users (id, role, username, full_name, phone_e164, phone_verified, password_hash, mfa_enabled, status, created_at, updated_at)
       VALUES (?, 'trustee', ?, ?, ?, 1, ?, 1, 'active', ?, ?)`
    ).run(tUserId, username, `Independent Trustee ${slot}`, `+91990000010${slot}`, hash, nowIso, nowIso);
    const totp = services.authService.provisionMfaForUser(tUserId, username);

    db.prepare(
      `INSERT INTO trustees (id, user_id, slot_number, status, created_at) VALUES (?, ?, ?, 'active', ?)`
    ).run(tId, tUserId, slot, nowIso);

    trustees.push({
      trusteeId: tId,
      userId: tUserId,
      slot,
      username,
      password,
      totpSecret: totp.base32Secret,
    });
  }

  // Create Conductors for Centre 101 and Centre 102
  const cond101 = await services.adminService.createConductor({
    username: 'conductor.101',
    fullName: 'Invigilator Centre 101',
    phoneRaw: '+919900000201',
    password: 'Conductor101!Pass2026',
    centreId: c101,
    actorUserId: adminId,
  });
  const cond102 = await services.adminService.createConductor({
    username: 'conductor.102',
    fullName: 'Invigilator Centre 102',
    phoneRaw: '+919900000202',
    password: 'Conductor102!Pass2026',
    centreId: c102,
    actorUserId: adminId,
  });

  // Create Active Scheduled Examination (window: -30 min to +120 min)
  const startIso = new Date(now.getTime() - 30 * 60 * 1000).toISOString();
  const endIso = new Date(now.getTime() + 120 * 60 * 1000).toISOString();
  const exam = services.adminService.createExamination({
    examCode: 'CS-401-SEC',
    title: 'Applied Cryptography & Systems Security',
    subjectName: 'Computer Science & Security',
    scheduledStart: startIso,
    scheduledEnd: endIso,
    durationMinutes: 120,
    rules: {
      singleSessionOnly: true,
      noExternalResources: true,
      watermarkTrackingEnabled: true,
    },
    actorUserId: adminId,
  });

  services.adminService.assignConductorToExamCentre({
    examId: exam.id,
    centreId: c101,
    conductorUserId: cond101.id,
    actorUserId: adminId,
  });
  services.adminService.assignConductorToExamCentre({
    examId: exam.id,
    centreId: c102,
    conductorUserId: cond102.id,
    actorUserId: adminId,
  });

  // Seal Encrypted Question Paper (AES-256-GCM envelope)
  const paper = services.paperService.uploadEncryptedPaperVersion({
    examId: exam.id,
    actorUserId: 'paper-sealing-pipeline',
    actorRole: 'pipeline',
    payload: {
      title: 'CS-401 Applied Cryptography & Systems Security Final Examination',
      subject: 'Computer Science & Security',
      instructions: [
        'Answer all sections carefully within the 120-minute session.',
        'Each question paper copy carries a student-specific forensic watermark.',
      ],
      questions: [
        {
          id: 'Q1',
          prompt: 'Explain why AES-256-GCM requires a unique 96-bit nonce per encryption under the same key.',
          options: [
            'To prevent authentication key recovery and keystream reuse',
            'To compress the ciphertext length',
            'To eliminate the need for SHA-256',
            'To allow ECB block chaining',
          ],
          marks: 10,
        },
        {
          id: 'Q2',
          prompt: 'Describe how a 3-of-5 threshold authorization prevents unilateral question paper release.',
          marks: 15,
        },
      ],
    },
  });

  // Create Students in Centre 101 and Centre 102
  const s101Password = 'Student101!Pass2026';
  const s101 = await services.authService.registerStudent({
    fullName: 'Aarav Sharma',
    registrationNumber: 'REG-101-001',
    phoneRaw: '+919900001001',
    password: s101Password,
    centreId: c101,
    examId: exam.id,
    createdByUserId: adminId,
    createdByRole: 'admin',
  });

  const s102Password = 'Student102!Pass2026';
  const s102 = await services.authService.registerStudent({
    fullName: 'Priya Nair',
    registrationNumber: 'REG-102-001',
    phoneRaw: '+919900001002',
    password: s102Password,
    centreId: c102,
    examId: exam.id,
    createdByUserId: adminId,
    createdByRole: 'admin',
  });

  // Create initial pending release request
  const releaseReq = services.trusteeService.createReleaseRequest({
    examId: exam.id,
    sessionIdentifier: 'MORNING-SESSION-2026',
    expiresInMinutes: 240,
    actorUserId: adminId,
    actorRole: 'admin',
  });

  return {
    centres: { c101, c102, c103 },
    admin: {
      userId: adminId,
      username: 'admin.root',
      password: adminPassword,
      totpSecret: adminTotp.base32Secret,
    },
    trustees,
    conductors: {
      c101: { userId: cond101.id, username: 'conductor.101', password: 'Conductor101!Pass2026' },
      c102: { userId: cond102.id, username: 'conductor.102', password: 'Conductor102!Pass2026' },
    },
    students: {
      s101: { userId: s101.userId, regNo: 'REG-101-001', phone: '+919900001001', password: s101Password, centreId: c101 },
      s102: { userId: s102.userId, regNo: 'REG-102-001', phone: '+919900001002', password: s102Password, centreId: c102 },
    },
    examId: exam.id,
    paperVersionId: paper.paperVersionId,
    paperSha256: paper.plaintextSha256,
    releaseRequestId: releaseReq.id,
  };
}

// Run directly as CLI seed script
const isMain = process.argv[1]?.endsWith('seed.ts') || process.argv[1]?.endsWith('seed.js');
if (isMain) {
  const config = loadConfig();
  const db = openDatabase(config.sqlitePath);
  applyMigrations(db);
  const existing = db.prepare('SELECT COUNT(*) as cnt FROM users').get() as { cnt: number };
  if (existing.cnt > 0) {
    console.log('Database already seeded. Skipping.');
    db.close();
  } else {
    seedDatabase(db, config).then((fixtures) => {
      console.log('Seed completed cleanly:');
      console.log(`- Exam ID: ${fixtures.examId} (Release Request: ${fixtures.releaseRequestId})`);
      console.log(`- Admin: ${fixtures.admin.username} / ${fixtures.admin.password} | TOTP Secret: ${fixtures.admin.totpSecret}`);
      fixtures.trustees.forEach((t) => {
        console.log(`- Trustee ${t.slot}: ${t.username} / ${t.password} | TOTP Secret: ${t.totpSecret}`);
      });
      console.log(`- Conductor 101: ${fixtures.conductors.c101.username} / ${fixtures.conductors.c101.password}`);
      console.log(`- Conductor 102: ${fixtures.conductors.c102.username} / ${fixtures.conductors.c102.password}`);
      console.log(`- Student 101: ${fixtures.students.s101.regNo} (${fixtures.students.s101.phone}) / ${fixtures.students.s101.password}`);
      console.log(`- Student 102: ${fixtures.students.s102.regNo} (${fixtures.students.s102.phone}) / ${fixtures.students.s102.password}`);
      db.close();
    });
  }
}
