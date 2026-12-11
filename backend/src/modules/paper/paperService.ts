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
        `SELECT DISTINCT qp.exam_id, e.exam_code, e.title, pv.version_number, pv.lifecycle_state
         FROM question_papers qp
         JOIN examinations e ON e.id = qp.exam_id
         JOIN paper_versions pv ON pv.paper_id = qp.id
         WHERE pv.is_current = 1`
      )
      .all() as Array<{
      exam_id: string;
      exam_code: string;
      title: string;
      version_number: number;
      lifecycle_state: PaperLifecycleState;
    }>;

    return exams.map((e) => {
      const check = this.verifyPaperIntegrity(e.exam_id);
      const latestMeta = this.getCurrentPaperMetadata(e.exam_id);
      return {
        examId: e.exam_id,
        examCode: e.exam_code,
        title: e.title,
        versionNumber: e.version_number,
        lifecycleState: latestMeta?.lifecycle_state ?? e.lifecycle_state,
        ...check,
      };
    });
  }

  /**
   * Detects the source of a suspected leaked paper via:
   * 1. Forensic Watermark Tag / Question Code (e.g. A1B2C3D4E5F60718 or A1B2C3D4E5F60718-Q1)
   * 2. SHA-256 Digest / Suspected Content Hash matching against sealed paper_versions
   * Strictly returns metadata & attribution ONLY — never returns stored paper plaintext.
   */
  async detectLeakedOrTamperedPaper(params: {
    query: string;
    triggerLockdownOnMatch?: boolean;
    actorUserId: string;
    actorRole: string;
  }) {
    const trimmed = params.query.trim();
    if (!trimmed) {
      throw Object.assign(new Error('Provide a forensic watermark tag, question code, or SHA-256 digest.'), {
        statusCode: 400,
      });
    }

    // 1. Check for 16-hex forensic watermark tag (optionally followed by -Q<n>)
    const wmMatch = trimmed.match(/\b([0-9a-fA-F]{16})(?:-Q\d+)?\b/);
    if (wmMatch && !/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      const watermarkTag = wmMatch[1]!.toUpperCase();
      const hit = this.db
        .prepare(
          `SELECT eat.jti, eat.student_user_id, eat.exam_id, eat.centre_id, eat.paper_version_id,
                  eat.issued_at, eat.expires_at, eat.use_count, eat.revoked_at, eat.watermark_tag,
                  u.full_name as student_name, sp.registration_number,
                  c.code as centre_code, c.name as centre_name,
                  e.exam_code, e.title as exam_title,
                  pv.version_number, pv.lifecycle_state
           FROM exam_access_tokens eat
           JOIN users u ON u.id = eat.student_user_id
           JOIN student_profiles sp ON sp.user_id = eat.student_user_id
           JOIN centres c ON c.id = eat.centre_id
           JOIN examinations e ON e.id = eat.exam_id
           JOIN paper_versions pv ON pv.id = eat.paper_version_id
           WHERE eat.watermark_tag = ?`
        )
        .get(watermarkTag) as
        | {
            jti: string;
            student_user_id: string;
            exam_id: string;
            centre_id: string;
            paper_version_id: string;
            issued_at: string;
            expires_at: string;
            use_count: number;
            revoked_at: string | null;
            watermark_tag: string;
            student_name: string;
            registration_number: string;
            centre_code: string;
            centre_name: string;
            exam_code: string;
            exam_title: string;
            version_number: number;
            lifecycle_state: PaperLifecycleState;
          }
        | undefined;

      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: params.actorRole,
        examId: hit?.exam_id ?? null,
        centreId: hit?.centre_id ?? null,
        action: 'paper.leak_detection_query',
        result: hit ? 'success' : 'failure',
        metadata: {
          mode: 'forensic_watermark',
          matched: Boolean(hit),
          watermarkTag,
          registrationNumber: hit?.registration_number ?? null,
        },
      });

      if (hit) {
        let lockdownIncidentId: string | null = null;
        if (params.triggerLockdownOnMatch && this.lockdown) {
          const lockRes = await this.lockdown.handleDetectedEvent({
            severity: 'CRITICAL',
            examId: hit.exam_id,
            paperVersionId: hit.paper_version_id,
            actorUserId: hit.student_user_id,
            actorRole: 'student',
            detectionRule: 'paper.confirmed_compromise',
            riskScore: 100,
            reason: `Confirmed leaked copy traced via watermark ${watermarkTag} (${hit.registration_number}, Centre ${hit.centre_code}).`,
            terminateSuspiciousSession: true,
            revokeUserTokens: true,
          });
          lockdownIncidentId = lockRes.incidentId;
        }

        return {
          matched: true,
          matchType: 'forensic_watermark' as const,
          watermarkTag,
          lockdownTriggered: Boolean(lockdownIncidentId),
          lockdownIncidentId,
          attribution: {
            studentName: hit.student_name,
            registrationNumber: hit.registration_number,
            centreCode: hit.centre_code,
            centreName: hit.centre_name,
            examId: hit.exam_id,
            examCode: hit.exam_code,
            examTitle: hit.exam_title,
            versionNumber: hit.version_number,
            lifecycleState: lockdownIncidentId ? 'LOCKDOWN' : hit.lifecycle_state,
            tokenJti: hit.jti,
            issuedAt: hit.issued_at,
            useCount: hit.use_count,
            revokedAt: hit.revoked_at,
          },
        };
      }
    }

    // 2. SHA-256 fingerprint match (accepts 64-hex digest directly, or hashes raw text without storing/exposing it)
    const candidateSha256 = /^[0-9a-fA-F]{64}$/.test(trimmed)
      ? trimmed.toLowerCase()
      : sha256Hex(Buffer.from(trimmed, 'utf8'));

    const hashHit = this.db
      .prepare(
        `SELECT pv.id as paper_version_id, pv.version_number, pv.plaintext_sha256,
                pv.ciphertext_sha256, pv.lifecycle_state, pv.compromised_at,
                qp.exam_id, e.exam_code, e.title as exam_title
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         JOIN examinations e ON e.id = qp.exam_id
         WHERE LOWER(pv.plaintext_sha256) = ? OR LOWER(pv.ciphertext_sha256) = ?
         ORDER BY pv.created_at DESC LIMIT 1`
      )
      .get(candidateSha256, candidateSha256) as
      | {
          paper_version_id: string;
          version_number: number;
          plaintext_sha256: string;
          ciphertext_sha256: string;
          lifecycle_state: PaperLifecycleState;
          compromised_at: string | null;
          exam_id: string;
          exam_code: string;
          exam_title: string;
        }
      | undefined;

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      examId: hashHit?.exam_id ?? null,
      action: 'paper.fingerprint_detection_query',
      result: hashHit ? 'success' : 'failure',
      metadata: {
        mode: 'sha256_fingerprint',
        matched: Boolean(hashHit),
        sha256: candidateSha256,
      },
    });

    if (hashHit) {
      const matchKind =
        hashHit.plaintext_sha256.toLowerCase() === candidateSha256 ? 'plaintext_sha256' : 'ciphertext_sha256';
      let lockdownIncidentId: string | null = null;
      if (params.triggerLockdownOnMatch && this.lockdown) {
        const lockRes = await this.lockdown.handleDetectedEvent({
          severity: 'CRITICAL',
          examId: hashHit.exam_id,
          paperVersionId: hashHit.paper_version_id,
          actorUserId: params.actorUserId,
          actorRole: params.actorRole,
          detectionRule: 'paper.confirmed_compromise',
          riskScore: 100,
          reason: `Confirmed paper match via ${matchKind} fingerprint on ${hashHit.exam_code} v${hashHit.version_number}.`,
        });
        lockdownIncidentId = lockRes.incidentId;
      }

      return {
        matched: true,
        matchType: matchKind,
        sha256: candidateSha256,
        lockdownTriggered: Boolean(lockdownIncidentId),
        lockdownIncidentId,
        examination: {
          examId: hashHit.exam_id,
          examCode: hashHit.exam_code,
          examTitle: hashHit.exam_title,
          versionNumber: hashHit.version_number,
          lifecycleState: lockdownIncidentId ? 'LOCKDOWN' : hashHit.lifecycle_state,
          compromisedAt: hashHit.compromised_at,
        },
      };
    }

    return {
      matched: false,
      matchType: 'none' as const,
      checkedSha256: candidateSha256,
    };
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

  /**
   * Produces a pre-staged encrypted paper bundle for an offline-capable centre.
   * The ciphertext stays encrypted; only the DEK is unwrapped under paperKek and
   * immediately re-wrapped under an offline terminal key without touching plaintext.
   */
  exportSealedOfflinePaperBundle(params: {
    examId: string;
    centreId: string;
    offlineWrapKey: Buffer;
  }) {
    if (params.offlineWrapKey.length !== 32) {
      throw new Error('offlineWrapKey must be 32 bytes.');
    }

    const row = this.db
      .prepare(
        `SELECT pv.id, pv.paper_id, pv.version_number, pv.storage_filename,
                pv.content_iv_hex, pv.content_auth_tag_hex, pv.wrapped_dek_hex,
                pv.dek_wrap_iv_hex, pv.dek_wrap_tag_hex, pv.plaintext_sha256,
                pv.ciphertext_sha256, pv.lifecycle_state
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         WHERE qp.exam_id = ? AND pv.is_current = 1`
      )
      .get(params.examId) as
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
        }
      | undefined;

    if (!row) {
      throw Object.assign(new Error('No active encrypted question paper found for examination.'), { statusCode: 404 });
    }
    if (LOCKED_PAPER_STATES.has(row.lifecycle_state)) {
      throw Object.assign(new Error(`Paper is in locked state '${row.lifecycle_state}'.`), { statusCode: 423 });
    }

    const blobPath = this.resolveSafeBlobPath(row.storage_filename);
    const ciphertext = fs.readFileSync(blobPath);
    if (row.ciphertext_sha256 && sha256Hex(ciphertext) !== row.ciphertext_sha256) {
      throw Object.assign(new Error('Encrypted paper ciphertext SHA-256 mismatch.'), { statusCode: 423 });
    }

    const unwrapAad = Buffer.from(`dek-wrap:${row.paper_id}:v${row.version_number}`);
    const unwrapDecipher = crypto.createDecipheriv(
      'aes-256-gcm',
      this.config.paperKek,
      Buffer.from(row.dek_wrap_iv_hex, 'hex')
    );
    unwrapDecipher.setAAD(unwrapAad);
    unwrapDecipher.setAuthTag(Buffer.from(row.dek_wrap_tag_hex, 'hex'));
    const dek = Buffer.concat([
      unwrapDecipher.update(Buffer.from(row.wrapped_dek_hex, 'hex')),
      unwrapDecipher.final(),
    ]);

    try {
      const offlineWrapIv = crypto.randomBytes(12);
      const offlineAad = Buffer.from(`offline-dek:${params.examId}:${params.centreId}:v${row.version_number}`);
      const rewrapCipher = crypto.createCipheriv('aes-256-gcm', params.offlineWrapKey, offlineWrapIv);
      rewrapCipher.setAAD(offlineAad);
      const offlineWrappedDek = Buffer.concat([rewrapCipher.update(dek), rewrapCipher.final()]);
      const offlineDekTag = rewrapCipher.getAuthTag();

      return {
        paperId: row.paper_id,
        paperVersionId: row.id,
        versionNumber: row.version_number,
        examId: params.examId,
        centreId: params.centreId,
        ciphertextB64: ciphertext.toString('base64'),
        contentIvHex: row.content_iv_hex,
        contentAuthTagHex: row.content_auth_tag_hex,
        plaintextSha256: row.plaintext_sha256,
        offlineWrappedDekHex: offlineWrappedDek.toString('hex'),
        offlineDekWrapIvHex: offlineWrapIv.toString('hex'),
        offlineDekWrapTagHex: offlineDekTag.toString('hex'),
      };
    } finally {
      dek.fill(0);
    }
  }
}
