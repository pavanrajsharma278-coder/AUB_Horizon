import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import { decryptPaperEnvelope, encryptPaperEnvelope, sha256Hex } from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import {
  LOCKED_PAPER_STATES,
  type LockdownService,
  type PaperLifecycleState,
} from '../security/lockdownService.js';

export interface QuestionItem {
  id: string;
  prompt: string;
  options?: string[];
  marks: number;
}

export interface QuestionPaperPayload {
  title: string;
  subject: string;
  instructions: string[];
  questions: QuestionItem[];
}

export interface WatermarkedPaperResponse {
  examId: string;
  paperVersionId: string;
  versionNumber: number;
  plaintextSha256: string;
  watermark: {
    registrationNumber: string;
    centreId: string;
    watermarkTag: string;
    issuedAt: string;
    notice: string;
  };
  paper: {
    title: string;
    subject: string;
    instructions: string[];
    questions: Array<QuestionItem & { forensicCode: string }>;
  };
}

const SAFE_BLOB_NAME = /^[0-9a-f-]{36}\.enc$/i;

export class PaperService {
  private lockdown?: LockdownService;

  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly audit: AuditService
  ) {
    fs.mkdirSync(this.config.paperStorageDir, { recursive: true });
  }

  attachLockdownService(lockdown: LockdownService): void {
    this.lockdown = lockdown;
  }

  private resolveSafeBlobPath(storageFilename: string): string {
    if (!SAFE_BLOB_NAME.test(storageFilename)) {
      throw new Error('Invalid encrypted paper blob filename.');
    }
    const baseDir = path.resolve(this.config.paperStorageDir);
    const fullPath = path.resolve(baseDir, storageFilename);
    if (!fullPath.startsWith(baseDir + path.sep)) {
      throw new Error('Path traversal attempt blocked.');
    }
    return fullPath;
  }

  uploadEncryptedPaperVersion(params: {
    examId: string;
    payload: QuestionPaperPayload;
    actorUserId: string;
    actorRole: string;
  }) {
    const exam = this.db.prepare('SELECT id FROM examinations WHERE id = ?').get(params.examId) as
      | { id: string }
      | undefined;
    if (!exam) {
      throw Object.assign(new Error('Examination not found.'), { statusCode: 404 });
    }

    const plaintextBuffer = Buffer.from(JSON.stringify(params.payload), 'utf8');
    const nowIso = new Date().toISOString();

    return runInTransaction(this.db, () => {
      let paperRow = this.db
        .prepare('SELECT id FROM question_papers WHERE exam_id = ?')
        .get(params.examId) as { id: string } | undefined;

      if (!paperRow) {
        const paperId = crypto.randomUUID();
        this.db
          .prepare('INSERT INTO question_papers (id, exam_id, created_at) VALUES (?, ?, ?)')
          .run(paperId, params.examId, nowIso);
        paperRow = { id: paperId };
      }

      const maxVersionRow = this.db
        .prepare('SELECT COALESCE(MAX(version_number), 0) as max_ver FROM paper_versions WHERE paper_id = ?')
        .get(paperRow.id) as { max_ver: number };
      const versionNumber = maxVersionRow.max_ver + 1;

      const envelope = encryptPaperEnvelope(plaintextBuffer, this.config.paperKek, {
        paperId: paperRow.id,
        versionNumber,
      });
      const ciphertextSha256 = sha256Hex(envelope.ciphertext);

      const storageFilename = `${crypto.randomUUID()}.enc`;
      const blobPath = this.resolveSafeBlobPath(storageFilename);
      fs.writeFileSync(blobPath, envelope.ciphertext, { mode: 0o600 });

      // Mark compromised if replacing a locked/compromised version while preserving old encrypted blobs
      this.db
        .prepare(
          `UPDATE paper_versions
           SET is_current = 0,
               compromised_at = CASE
                 WHEN is_current = 1 AND lifecycle_state IN ('LOCKDOWN', 'UNDER_INVESTIGATION', 'RECOVERY_PENDING', 'SUSPICIOUS')
                   AND compromised_at IS NULL
                 THEN ?
                 ELSE compromised_at
               END
           WHERE paper_id = ?`
        )
        .run(nowIso, paperRow.id);

      const paperVersionId = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO paper_versions (
            id, paper_id, version_number, storage_filename,
            content_iv_hex, content_auth_tag_hex,
            wrapped_dek_hex, dek_wrap_iv_hex, dek_wrap_tag_hex,
            plaintext_sha256, ciphertext_sha256, lifecycle_state, is_current, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ENCRYPTED', 1, ?)`
        )
        .run(
          paperVersionId,
          paperRow.id,
          versionNumber,
          storageFilename,
          envelope.contentIvHex,
          envelope.contentAuthTagHex,
          envelope.wrappedDekHex,
          envelope.dekWrapIvHex,
          envelope.dekWrapTagHex,
          envelope.plaintextSha256,
          ciphertextSha256,
          nowIso
        );

      // CRITICAL: Any paper modification invalidates all prior pending/authorized release requests!
      this.db
        .prepare(
          `UPDATE release_requests
           SET status = 'invalidated'
           WHERE exam_id = ? AND status IN ('pending', 'authorized')`
        )
        .run(params.examId);

      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: params.actorRole,
        examId: params.examId,
        action: 'paper.version_uploaded',
        result: 'success',
        metadata: {
          paperId: paperRow.id,
          paperVersionId,
          versionNumber,
          plaintextSha256: envelope.plaintextSha256,
          priorApprovalsInvalidated: true,
        },
      });

      return {
        paperId: paperRow.id,
        paperVersionId,
        versionNumber,
        plaintextSha256: envelope.plaintextSha256,
        createdAt: nowIso,
      };
    });
  }

  getCurrentPaperMetadata(examId: string) {
    return this.db
      .prepare(
        `SELECT pv.id as paper_version_id, pv.paper_id, pv.version_number, pv.plaintext_sha256,
                pv.ciphertext_sha256, pv.lifecycle_state, pv.lockdown_incident_id, pv.compromised_at, pv.created_at
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         WHERE qp.exam_id = ? AND pv.is_current = 1`
      )
      .get(examId) as
      | {
          paper_version_id: string;
          paper_id: string;
          version_number: number;
          plaintext_sha256: string;
          ciphertext_sha256: string;
          lifecycle_state: PaperLifecycleState;
          lockdown_incident_id: string | null;
          compromised_at: string | null;
          created_at: string;
        }
      | undefined;
  }

  /**
   * Verifies encrypted blob existence, ciphertext SHA-256 digest, and release-metadata consistency
   * without exposing plaintext. Fails closed with automatic CRITICAL emergency lockdown on tamper.
   */
  verifyPaperIntegrity(examId: string): {
    valid: boolean;
    reason?: string;
    incidentId?: string;
    paperVersionId?: string;
  } {
    const row = this.db
      .prepare(
        `SELECT pv.id, pv.paper_id, pv.version_number, pv.storage_filename,
                pv.plaintext_sha256, pv.ciphertext_sha256, pv.lifecycle_state, pv.compromised_at
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         WHERE qp.exam_id = ? AND pv.is_current = 1`
      )
      .get(examId) as
      | {
          id: string;
          paper_id: string;
          version_number: number;
          storage_filename: string;
          plaintext_sha256: string;
          ciphertext_sha256: string;
          lifecycle_state: PaperLifecycleState;
          compromised_at: string | null;
        }
      | undefined;

    if (!row) {
      return { valid: false, reason: 'No active question paper version found.' };
    }

    const triggerTamperLockdown = (detectionRule: string, reason: string) => {
      if (this.lockdown) {
        const res = this.lockdown.triggerLockdownSync({
          examId,
          paperVersionId: row.id,
          detectionRule,
          reason,
        });
        return { valid: false, reason, incidentId: res.incidentId, paperVersionId: row.id };
      }
      return { valid: false, reason, paperVersionId: row.id };
    };

    let blobPath: string;
    try {
      blobPath = this.resolveSafeBlobPath(row.storage_filename);
    } catch {
      return triggerTamperLockdown('integrity.file_tamper', 'Invalid encrypted paper storage path detected.');
    }

    if (!fs.existsSync(blobPath)) {
      return triggerTamperLockdown(
        'integrity.file_tamper',
        `Encrypted paper blob '${row.storage_filename}' is missing from secure storage.`
      );
    }

    const ciphertext = fs.readFileSync(blobPath);
    if (row.ciphertext_sha256 && row.ciphertext_sha256.length > 0) {
      const actualCipherHash = sha256Hex(ciphertext);
      if (actualCipherHash !== row.ciphertext_sha256) {
        return triggerTamperLockdown(
          'integrity.hash_mismatch',
          `Encrypted question paper file hash mismatch on v${row.version_number}; possible storage tampering.`
        );
      }
    }

    // Verify any active authorized release request matches this exact paper version & plaintext hash
    const activeReq = this.db
      .prepare(
        `SELECT id, paper_version_id, paper_sha256
         FROM release_requests
         WHERE exam_id = ? AND status = 'authorized'
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(examId) as { id: string; paper_version_id: string; paper_sha256: string } | undefined;

    if (
      activeReq &&
      (activeReq.paper_version_id !== row.id || activeReq.paper_sha256 !== row.plaintext_sha256)
    ) {
      return triggerTamperLockdown(
        'integrity.version_substitution',
        'Authorized release metadata does not match active paper version or SHA-256 digest.'
      );
    }

    return { valid: true, paperVersionId: row.id };
  }

  verifyAllCurrentPapersIntegrity() {
    const exams = this.db
      .prepare(
        `SELECT DISTINCT qp.exam_id
         FROM question_papers qp
         JOIN paper_versions pv ON pv.paper_id = qp.id
         WHERE pv.is_current = 1`
      )
      .all() as Array<{ exam_id: string }>;

    return exams.map((e) => ({
      examId: e.exam_id,
      ...this.verifyPaperIntegrity(e.exam_id),
    }));
  }

  /**
   * Controlled internal decryption method. ONLY invoked by StudentService after
   * verifying 3-of-5 quorum, Ed25519 release signature, exam schedule window,
   * student OTP session, centre binding, and short-lived Ed25519 exam access token.
   */
  decryptForAuthorizedStudent(params: {
    examId: string;
    paperVersionId: string;
    registrationNumber: string;
    centreId: string;
    watermarkTag: string;
  }): WatermarkedPaperResponse {
    const row = this.db
      .prepare(
        `SELECT pv.*, qp.exam_id
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         WHERE pv.id = ? AND qp.exam_id = ? AND pv.is_current = 1`
      )
      .get(params.paperVersionId, params.examId) as
      | {
          id: string;
          paper_id: string;
          version_number: number;
          storage_filename: string;
          content_iv_hex: string;
          content_auth_tag_hex: string;
          wrapped_dek_hex: string;
          dek_wrap_iv_hex: string;
          dek_wrap_tag_hex: string;
          plaintext_sha256: string;
          ciphertext_sha256: string;
          lifecycle_state: PaperLifecycleState;
          compromised_at: string | null;
          exam_id: string;
        }
      | undefined;

    if (!row) {
      throw Object.assign(new Error('Active paper version not found for exam.'), { statusCode: 404 });
    }

    if (row.compromised_at !== null || LOCKED_PAPER_STATES.has(row.lifecycle_state)) {
      throw Object.assign(
        new Error(`Paper access blocked: paper is currently in '${row.lifecycle_state}' security hold.`),
        { statusCode: 423 }
      );
    }

    const integrity = this.verifyPaperIntegrity(params.examId);
    if (!integrity.valid) {
      throw Object.assign(
        new Error(`Paper decryption disabled: ${integrity.reason ?? 'integrity check failed'}`),
        { statusCode: 423 }
      );
    }

    const blobPath = this.resolveSafeBlobPath(row.storage_filename);
    if (!fs.existsSync(blobPath)) {
      throw Object.assign(new Error('Encrypted question paper storage blob missing.'), { statusCode: 500 });
    }

    const ciphertext = fs.readFileSync(blobPath);
    let plaintextBuf: Buffer;
    try {
      plaintextBuf = decryptPaperEnvelope(
        {
          ciphertext,
          contentIvHex: row.content_iv_hex,
          contentAuthTagHex: row.content_auth_tag_hex,
          wrappedDekHex: row.wrapped_dek_hex,
          dekWrapIvHex: row.dek_wrap_iv_hex,
          dekWrapTagHex: row.dek_wrap_tag_hex,
          plaintextSha256: row.plaintext_sha256,
        },
        this.config.paperKek,
        { paperId: row.paper_id, versionNumber: row.version_number }
      );
    } catch (err) {
      this.lockdown?.triggerLockdownSync({
        examId: params.examId,
        paperVersionId: row.id,
        detectionRule: 'integrity.file_tamper',
        reason: `AES-256-GCM decryption or SHA-256 verification failed: ${(err as Error).message}`,
      });
      throw Object.assign(new Error('Paper integrity verification failed; emergency lockdown initiated.'), {
        statusCode: 423,
      });
    }

    if (row.lifecycle_state === 'RELEASE_AUTHORIZED' || row.lifecycle_state === 'REAUTHORIZED') {
      this.db.prepare("UPDATE paper_versions SET lifecycle_state = 'ACTIVE' WHERE id = ?").run(row.id);
    }

    const parsed = JSON.parse(plaintextBuf.toString('utf8')) as QuestionPaperPayload;
    const issuedAt = new Date().toISOString();

    return {
      examId: params.examId,
      paperVersionId: row.id,
      versionNumber: row.version_number,
      plaintextSha256: row.plaintext_sha256,
      watermark: {
        registrationNumber: params.registrationNumber,
        centreId: params.centreId,
        watermarkTag: params.watermarkTag,
        issuedAt,
        notice: 'Forensic session watermark embedded. Watermarking supports leak attribution only.',
      },
      paper: {
        title: parsed.title,
        subject: parsed.subject,
        instructions: parsed.instructions,
        questions: parsed.questions.map((q, idx) => ({
          ...q,
          forensicCode: `${params.watermarkTag}-Q${idx + 1}`,
        })),
      },
    };
  }
}
