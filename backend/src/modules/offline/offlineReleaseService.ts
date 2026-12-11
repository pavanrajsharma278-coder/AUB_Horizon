import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import {
  OFFLINE_RELEASE_MAX_BYTES,
  encodeAndSignOfflineRelease,
  sha256Hex,
  signEd25519Payload,
  verifyEd25519Payload,
  verifyOfflineReleasePayload,
  verifySignedCentreCredentialOffline,
} from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { CentreManagementService } from '../centres/centreManagementService.js';
import type { PaperService, QuestionPaperPayload } from '../paper/paperService.js';
import type { LockdownService } from '../security/lockdownService.js';
import type { TrusteeService } from '../trustee/trusteeService.js';

export interface SealedOfflinePaperBundle {
  paperId: string;
  paperVersionId: string;
  versionNumber: number;
  examId: string;
  centreId: string;
  ciphertextB64: string;
  contentIvHex: string;
  contentAuthTagHex: string;
  plaintextSha256: string;
  offlineWrappedDekHex: string;
  offlineDekWrapIvHex: string;
  offlineDekWrapTagHex: string;
}

export interface SignedOfflineAuditEvent {
  eventId: string;
  centreId: string;
  examId: string;
  releaseAuthId?: string;
  releaseRequestId: string;
  nonceHex: string;
  eventType: string;
  eventTimestamp: string;
  credentialId: string;
  paperVersionId: string;
  plaintextSha256: string;
  signatureB64u: string;
}

export function deriveOfflineTerminalWrapKey(centreRawSecret: string, examId: string, centreId: string): Buffer {
  return crypto
    .createHash('sha256')
    .update(`aegis-offline-wrap:${centreId}:${examId}:${centreRawSecret}`)
    .digest();
}

function decryptOfflineSealedBundle(bundle: SealedOfflinePaperBundle, offlineWrapKey: Buffer): QuestionPaperPayload {
  const wrapAad = Buffer.from(`offline-dek:${bundle.examId}:${bundle.centreId}:v${bundle.versionNumber}`);
  const unwrapDecipher = crypto.createDecipheriv(
    'aes-256-gcm',
    offlineWrapKey,
    Buffer.from(bundle.offlineDekWrapIvHex, 'hex')
  );
  unwrapDecipher.setAAD(wrapAad);
  unwrapDecipher.setAuthTag(Buffer.from(bundle.offlineDekWrapTagHex, 'hex'));
  const dek = Buffer.concat([
    unwrapDecipher.update(Buffer.from(bundle.offlineWrappedDekHex, 'hex')),
    unwrapDecipher.final(),
  ]);

  try {
    const contentAad = Buffer.from(`paper:${bundle.paperId}:v${bundle.versionNumber}`);
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(bundle.contentIvHex, 'hex')
    );
    decipher.setAAD(contentAad);
    decipher.setAuthTag(Buffer.from(bundle.contentAuthTagHex, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(bundle.ciphertextB64, 'base64')),
      decipher.final(),
    ]);

    const actualSha = sha256Hex(plaintext);
    const a = Buffer.from(actualSha, 'hex');
    const b = Buffer.from(bundle.plaintextSha256, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new Error('OFFLINE INTEGRITY FAILURE: decrypted paper SHA-256 mismatch.');
    }

    return JSON.parse(plaintext.toString('utf8')) as QuestionPaperPayload;
  } finally {
    dek.fill(0);
  }
}

/**
 * Pure disconnected execution helper for offline-capable centres.
 * Requires zero database connectivity: validates the Ed25519 centre credential cert,
 * validates the compact <=200-byte Ed25519 release payload, enforces expiry/replay/revocation
 * and centre+exam binding, decrypts the separately staged encrypted paper package, and returns
 * a signed local offline audit event for later synchronization.
 */
export function executeOfflineReleaseStandalone(params: {
  publicKeyB64: string;
  eventSigningPrivateKeyB64: string;
  expectedCentreId: string;
  expectedExamId: string;
  centreRawSecret: string;
  signedCentreCertB64: string;
  releasePayloadB64u: string;
  sealedBundle: SealedOfflinePaperBundle;
  usedNonces: Set<string>;
  revokedCredentialIds?: Set<string>;
  revokedNonces?: Set<string>;
  revokedReleaseRequestIds?: Set<string>;
  nowEpochSec?: number;
}) {
  const nowSec = params.nowEpochSec ?? Math.floor(Date.now() / 1000);

  // 1 & 2. Confirm centre is OFFLINE_CAPABLE and validate centre credential offline
  const credCert = verifySignedCentreCredentialOffline(
    params.signedCentreCertB64,
    params.centreRawSecret,
    params.expectedCentreId,
    params.publicKeyB64,
    nowSec
  );
  if (params.revokedCredentialIds?.has(credCert.credId)) {
    throw new Error('Centre credential has been revoked.');
  }

  // 3. Verify compact <= 200-byte Ed25519 offline release payload
  const claims = verifyOfflineReleasePayload(params.releasePayloadB64u, params.publicKeyB64, nowSec);

  // 4 & 5. Bind to exact centre & exam, and enforce anti-replay + revocation
  if (claims.centreId !== params.expectedCentreId) {
    throw new Error('Offline release payload is bound to a different examination centre.');
  }
  if (claims.examId !== params.expectedExamId || params.sealedBundle.examId !== params.expectedExamId) {
    throw new Error('Offline release payload is bound to a different examination.');
  }
  if (params.sealedBundle.centreId !== params.expectedCentreId) {
    throw new Error('Sealed paper bundle belongs to a different examination centre.');
  }
  if (claims.paperVersionNumber !== params.sealedBundle.versionNumber) {
    throw new Error('Offline release payload paper version mismatch.');
  }
  if (params.revokedNonces?.has(claims.nonceHex) || params.revokedReleaseRequestIds?.has(claims.releaseRequestId)) {
    throw new Error('Offline release authorization has been revoked.');
  }
  if (params.usedNonces.has(claims.nonceHex)) {
    throw new Error('Replay detected: offline release payload nonce already consumed.');
  }

  params.usedNonces.add(claims.nonceHex);

  // 6. Decrypt separately encrypted question paper only after valid authorization
  const wrapKey = deriveOfflineTerminalWrapKey(
    params.centreRawSecret,
    params.expectedExamId,
    params.expectedCentreId
  );
  const paper = decryptOfflineSealedBundle(params.sealedBundle, wrapKey);

  // 7. Record signed local offline audit event for synchronization
  const eventBody = {
    eventId: crypto.randomUUID(),
    centreId: params.expectedCentreId,
    examId: params.expectedExamId,
    releaseRequestId: claims.releaseRequestId,
    nonceHex: claims.nonceHex,
    eventType: 'offline.paper.released',
    eventTimestamp: new Date(nowSec * 1000).toISOString(),
    credentialId: credCert.credId,
    paperVersionId: params.sealedBundle.paperVersionId,
    plaintextSha256: params.sealedBundle.plaintextSha256,
  };
  const signatureB64u = signEd25519Payload(eventBody, params.eventSigningPrivateKeyB64);

  const signedAuditEvent: SignedOfflineAuditEvent = {
    ...eventBody,
    signatureB64u,
  };

  return {
    claims,
    credentialId: credCert.credId,
    paper,
    signedAuditEvent,
  };
}

export class OfflineReleaseService {
  private lockdown?: LockdownService;

  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
    private readonly centres: CentreManagementService,
    private readonly trusteeService: TrusteeService,
    private readonly paperService: PaperService
  ) {}

  attachLockdownService(lockdown: LockdownService): void {
    this.lockdown = lockdown;
  }

  /**
   * Issues a <= 200-byte Ed25519-signed offline release authorization for a specific OFFLINE_CAPABLE centre
   * ONLY AFTER verifying active 3-of-5 trustee authorization, centre eligibility, and active credential.
   */
  issueOfflineReleaseAuthorization(params: {
    examId: string;
    centreId: string;
    ttlSeconds?: number;
    actorUserId: string;
    actorRole: string;
  }) {
    const centre = this.db
      .prepare('SELECT id, code, connectivity_mode, status, assigned_exam_id FROM centres WHERE id = ?')
      .get(params.centreId) as
      | {
          id: string;
          code: string;
          connectivity_mode: 'ONLINE' | 'OFFLINE_CAPABLE';
          status: 'active' | 'suspended';
          assigned_exam_id: string | null;
        }
      | undefined;

    if (!centre) {
      throw Object.assign(new Error('Centre not found.'), { statusCode: 404 });
    }
    if (centre.status !== 'active') {
      throw Object.assign(new Error('Centre is suspended.'), { statusCode: 403 });
    }
    if (centre.connectivity_mode !== 'OFFLINE_CAPABLE') {
      throw Object.assign(
        new Error(`Centre ${centre.code} is configured as ONLINE and cannot receive offline release tokens.`),
        { statusCode: 403 }
      );
    }

    // Verify centre is assigned to this exam (either centres.assigned_exam_id or exam_centres table)
    const examCentreLink = this.db
      .prepare('SELECT id FROM exam_centres WHERE exam_id = ? AND centre_id = ?')
      .get(params.examId, params.centreId) as { id: string } | undefined;
    if (centre.assigned_exam_id !== params.examId && !examCentreLink) {
      throw Object.assign(
        new Error('Examination is not assigned to this offline centre.'),
        { statusCode: 403 }
      );
    }

    // Ensure at least one active unrevoked credential exists for this centre
    const nowIso = new Date().toISOString();
    const activeCred = this.db
      .prepare(
        `SELECT id FROM centre_credentials
         WHERE centre_id = ? AND revoked_at IS NULL AND expires_at > ?
         ORDER BY issued_at DESC LIMIT 1`
      )
      .get(params.centreId, nowIso) as { id: string } | undefined;
    if (!activeCred) {
      throw Object.assign(new Error('No valid active credential found for this offline centre.'), { statusCode: 403 });
    }

    // Enforce existing 3-of-5 trustee quorum & paper lock checks
    const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(params.examId);
    if (!releaseCheck.authorized || !releaseCheck.releaseRequest) {
      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: params.actorRole,
        examId: params.examId,
        centreId: params.centreId,
        action: 'offline.release_auth.denied',
        result: 'denied',
        metadata: { reason: releaseCheck.reason },
      });
      throw Object.assign(new Error(releaseCheck.reason ?? '3-of-5 trustee authorization required.'), {
        statusCode: 403,
      });
    }

    const paperVer = this.db
      .prepare('SELECT id, version_number FROM paper_versions WHERE id = ?')
      .get(releaseCheck.releaseRequest.paper_version_id) as { id: string; version_number: number } | undefined;
    if (!paperVer) {
      throw Object.assign(new Error('Paper version not found.'), { statusCode: 404 });
    }

    const ttlSeconds = Math.min(Math.max(params.ttlSeconds ?? 3600, 60), 86400);
    const issuedAt = Math.floor(Date.now() / 1000);
    const expiresAt = issuedAt + ttlSeconds;
    const nonceHex = crypto.randomBytes(12).toString('hex');

    const signed = encodeAndSignOfflineRelease(
      {
        examId: params.examId,
        centreId: params.centreId,
        releaseRequestId: releaseCheck.releaseRequest.id,
        paperVersionNumber: paperVer.version_number,
        issuedAt,
        expiresAt,
        nonceHex,
      },
      this.config.ed25519PrivateKeyB64
    );

    if (signed.rawBytesLength > OFFLINE_RELEASE_MAX_BYTES || signed.serializedBytesLength > OFFLINE_RELEASE_MAX_BYTES) {
      throw new Error('Serialized offline release payload exceeded 200-byte limit.');
    }

    const authId = crypto.randomUUID();
    this.db
      .prepare(
        `INSERT INTO offline_release_authorizations (
          id, exam_id, centre_id, release_request_id, paper_version_id, paper_version_number,
          nonce_hex, payload_b64u, payload_bytes, issued_at, expires_at, issued_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        authId,
        params.examId,
        params.centreId,
        releaseCheck.releaseRequest.id,
        paperVer.id,
        paperVer.version_number,
        nonceHex,
        signed.payloadB64u,
        signed.serializedBytesLength,
        new Date(issuedAt * 1000).toISOString(),
        new Date(expiresAt * 1000).toISOString(),
        params.actorUserId
      );

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      examId: params.examId,
      centreId: params.centreId,
      action: 'admin.offline_release_auth.issued',
      result: 'success',
      metadata: {
        offlineReleaseAuthId: authId,
        releaseRequestId: releaseCheck.releaseRequest.id,
        rawBytesLength: signed.rawBytesLength,
        serializedBytesLength: signed.serializedBytesLength,
      },
    });

    return {
      offlineReleaseAuthId: authId,
      examId: params.examId,
      centreId: params.centreId,
      centreCode: centre.code,
      releaseRequestId: releaseCheck.releaseRequest.id,
      paperVersionId: paperVer.id,
      paperVersionNumber: paperVer.version_number,
      payloadB64u: signed.payloadB64u,
      rawBytesLength: signed.rawBytesLength,
      serializedBytesLength: signed.serializedBytesLength,
      nonceHex,
      expiresAt: new Date(expiresAt * 1000).toISOString(),
    };
  }

  revokeOfflineReleaseAuthorization(params: {
    offlineReleaseAuthId: string;
    reason: string;
    actorUserId: string;
    actorRole: string;
  }) {
    const row = this.db
      .prepare('SELECT id, centre_id, exam_id, revoked_at FROM offline_release_authorizations WHERE id = ?')
      .get(params.offlineReleaseAuthId) as
      | { id: string; centre_id: string; exam_id: string; revoked_at: string | null }
      | undefined;
    if (!row) {
      throw Object.assign(new Error('Offline release authorization not found.'), { statusCode: 404 });
    }
    if (!row.revoked_at) {
      this.db
        .prepare('UPDATE offline_release_authorizations SET revoked_at = ? WHERE id = ?')
        .run(new Date().toISOString(), params.offlineReleaseAuthId);
    }
    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      examId: row.exam_id,
      centreId: row.centre_id,
      action: 'admin.offline_release_auth.revoked',
      result: 'success',
      metadata: { offlineReleaseAuthId: params.offlineReleaseAuthId, reason: params.reason },
    });
  }

  preparePreStagedEncryptedBundle(params: {
    examId: string;
    centreId: string;
    centreRawSecret: string;
    actorUserId: string;
    actorRole: string;
  }): SealedOfflinePaperBundle {
    // Validate centre is OFFLINE_CAPABLE and credential belongs to this centre
    const cred = this.centres.verifyCentreCredentialOnline({
      centreId: params.centreId,
      rawSecret: params.centreRawSecret,
    });
    if (cred.connectivityMode !== 'OFFLINE_CAPABLE') {
      throw Object.assign(new Error('Centre is not OFFLINE_CAPABLE.'), { statusCode: 403 });
    }

    const wrapKey = deriveOfflineTerminalWrapKey(params.centreRawSecret, params.examId, params.centreId);
    const bundle = this.paperService.exportSealedOfflinePaperBundle({
      examId: params.examId,
      centreId: params.centreId,
      offlineWrapKey: wrapKey,
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      examId: params.examId,
      centreId: params.centreId,
      action: 'admin.offline_bundle.staged',
      result: 'success',
      metadata: { paperVersionId: bundle.paperVersionId, plaintextSha256: bundle.plaintextSha256 },
    });

    return bundle;
  }

  /**
   * Server-verified offline-centre release endpoint (for connected reconciliation or simulation gateway):
   * Verifies centre credential + <=200B Ed25519 release payload + DB revocation/replay state.
   */
  verifyAndConsumeOfflineReleaseOnServer(params: {
    centreId: string;
    examId: string;
    centreRawSecret: string;
    payloadB64u: string;
  }) {
    const cred = this.centres.verifyCentreCredentialOnline({
      centreId: params.centreId,
      rawSecret: params.centreRawSecret,
    });
    if (cred.connectivityMode !== 'OFFLINE_CAPABLE') {
      throw Object.assign(new Error('Centre is not registered as OFFLINE_CAPABLE.'), { statusCode: 403 });
    }

    let claims;
    try {
      claims = verifyOfflineReleasePayload(params.payloadB64u, this.config.ed25519PublicKeyB64);
    } catch (err) {
      throw Object.assign(new Error((err as Error).message), { statusCode: 403 });
    }

    if (claims.centreId !== params.centreId || claims.examId !== params.examId) {
      throw Object.assign(new Error('Offline release payload is not bound to this centre/exam.'), {
        statusCode: 403,
      });
    }

    return runInTransaction(this.db, () => {
      const authRow = this.db
        .prepare(
          `SELECT id, revoked_at, used_at, expires_at
           FROM offline_release_authorizations
           WHERE nonce_hex = ? AND centre_id = ? AND exam_id = ?`
        )
        .get(claims.nonceHex, params.centreId, params.examId) as
        | { id: string; revoked_at: string | null; used_at: string | null; expires_at: string }
        | undefined;

      if (!authRow) {
        throw Object.assign(new Error('Unregistered offline release authorization.'), { statusCode: 403 });
      }
      if (authRow.revoked_at) {
        throw Object.assign(new Error('Offline release authorization has been revoked.'), { statusCode: 403 });
      }
      if (authRow.used_at) {
        throw Object.assign(new Error('Replay rejected: offline release authorization already consumed.'), {
          statusCode: 409,
        });
      }

      const consumedAt = new Date().toISOString();
      this.db
        .prepare('UPDATE offline_release_authorizations SET used_at = ? WHERE id = ?')
        .run(consumedAt, authRow.id);

      this.audit.record({
        actorRole: 'system',
        examId: params.examId,
        centreId: params.centreId,
        action: 'offline.release_auth.verified_and_consumed',
        result: 'success',
        metadata: { offlineReleaseAuthId: authRow.id, credentialId: cred.credentialId },
      });

      return {
        authorized: true,
        offlineReleaseAuthId: authRow.id,
        claims,
        consumedAt,
      };
    });
  }

  /**
   * Synchronizes signed offline audit events when connectivity returns.
   * Detects invalid signatures, duplicate event_ids, and conflicting nonce/centre claims.
   */
  syncOfflineAuditEvents(params: {
    centreId: string;
    centreRawSecret: string;
    events: SignedOfflineAuditEvent[];
  }) {
    const cred = this.centres.verifyCentreCredentialOnline({
      centreId: params.centreId,
      rawSecret: params.centreRawSecret,
    });
    if (cred.connectivityMode !== 'OFFLINE_CAPABLE') {
      throw Object.assign(new Error('Only OFFLINE_CAPABLE centres may synchronize offline audit logs.'), {
        statusCode: 403,
      });
    }

    const results: Array<{ eventId: string; status: 'accepted' | 'duplicate' | 'conflict'; reason?: string }> = [];
    const nowIso = new Date().toISOString();

    for (const ev of params.events) {
      if (ev.centreId !== params.centreId) {
        results.push({
          eventId: ev.eventId,
          status: 'conflict',
          reason: 'Cross-centre event mismatch.',
        });
        continue;
      }

      const unsignedBody = {
        eventId: ev.eventId,
        centreId: ev.centreId,
        examId: ev.examId,
        releaseRequestId: ev.releaseRequestId,
        nonceHex: ev.nonceHex,
        eventType: ev.eventType,
        eventTimestamp: ev.eventTimestamp,
        credentialId: ev.credentialId,
        paperVersionId: ev.paperVersionId,
        plaintextSha256: ev.plaintextSha256,
      };

      const sigOk = verifyEd25519Payload(unsignedBody, ev.signatureB64u, this.config.ed25519PublicKeyB64);
      if (!sigOk) {
        results.push({
          eventId: ev.eventId,
          status: 'conflict',
          reason: 'Invalid Ed25519 event signature.',
        });
        continue;
      }

      const outcome = runInTransaction(this.db, () => {
        const dup = this.db
          .prepare('SELECT id FROM offline_audit_sync WHERE event_id = ?')
          .get(ev.eventId) as { id: string } | undefined;
        if (dup) {
          return { status: 'duplicate' as const, reason: 'Event ID already synchronized.' };
        }

        const authRow = this.db
          .prepare(
            `SELECT id, centre_id, exam_id, revoked_at
             FROM offline_release_authorizations
             WHERE nonce_hex = ?`
          )
          .get(ev.nonceHex) as
          | { id: string; centre_id: string; exam_id: string; revoked_at: string | null }
          | undefined;

        let conflictReason: string | null = null;
        if (!authRow) {
          conflictReason = 'Unknown offline release nonce.';
        } else if (authRow.centre_id !== ev.centreId || authRow.exam_id !== ev.examId) {
          conflictReason = 'Nonce belongs to a different centre or examination.';
        } else if (authRow.revoked_at && authRow.revoked_at <= ev.eventTimestamp) {
          conflictReason = 'Offline release executed after authorization revocation timestamp.';
        } else {
          const priorNonceUse = this.db
            .prepare(
              `SELECT id, event_id FROM offline_audit_sync
               WHERE nonce_hex = ? AND sync_status = 'accepted'`
            )
            .get(ev.nonceHex) as { id: string; event_id: string } | undefined;
          if (priorNonceUse) {
            conflictReason = `Conflicting duplicate use of single-use nonce (already used in ${priorNonceUse.event_id}).`;
          }
        }

        const syncStatus: 'accepted' | 'conflict' = conflictReason ? 'conflict' : 'accepted';
        this.db
          .prepare(
            `INSERT INTO offline_audit_sync (
              id, event_id, centre_id, exam_id, release_auth_id, nonce_hex,
              event_type, event_timestamp, event_payload_json, signature_b64u,
              sync_status, conflict_reason, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            crypto.randomUUID(),
            ev.eventId,
            ev.centreId,
            ev.examId,
            authRow?.id ?? null,
            ev.nonceHex,
            ev.eventType,
            ev.eventTimestamp,
            JSON.stringify(unsignedBody),
            ev.signatureB64u,
            syncStatus,
            conflictReason,
            nowIso
          );

        if (syncStatus === 'accepted' && authRow) {
          this.db
            .prepare('UPDATE offline_release_authorizations SET used_at = COALESCE(used_at, ?) WHERE id = ?')
            .run(ev.eventTimestamp, authRow.id);
        }

        return { status: syncStatus, reason: conflictReason ?? undefined };
      });

      this.audit.record({
        actorRole: 'system',
        examId: ev.examId,
        centreId: ev.centreId,
        action: `offline.audit_sync.${outcome.status}`,
        result: outcome.status === 'accepted' ? 'success' : 'denied',
        metadata: { eventId: ev.eventId, nonceHex: ev.nonceHex, reason: outcome.reason ?? null },
      });

      if (outcome.status === 'conflict' && this.lockdown) {
        void this.lockdown.handleDetectedEvent({
          severity: 'HIGH',
          examId: ev.examId,
          paperVersionId: ev.paperVersionId,
          actorRole: 'system',
          detectionRule: 'offline.sync_conflict',
          riskScore: 80,
          reason: `Offline audit sync conflict at centre ${ev.centreId}: ${outcome.reason}`,
        });
      }

      results.push({ eventId: ev.eventId, ...outcome });
    }

    return {
      centreId: params.centreId,
      processed: results.length,
      acceptedCount: results.filter((r) => r.status === 'accepted').length,
      duplicateCount: results.filter((r) => r.status === 'duplicate').length,
      conflictCount: results.filter((r) => r.status === 'conflict').length,
      results,
    };
  }

  listOfflineAuthorizations(limit = 100) {
    return this.db
      .prepare(
        `SELECT ora.id, ora.exam_id, e.exam_code, ora.centre_id, c.code as centre_code,
                ora.release_request_id, ora.paper_version_number, ora.payload_bytes,
                ora.issued_at, ora.expires_at, ora.revoked_at, ora.used_at
         FROM offline_release_authorizations ora
         JOIN examinations e ON e.id = ora.exam_id
         JOIN centres c ON c.id = ora.centre_id
         ORDER BY ora.issued_at DESC LIMIT ?`
      )
      .all(Math.min(Math.max(limit, 1), 500)) as Array<Record<string, unknown>>;
  }

  listSyncedAuditEvents(limit = 100) {
    return this.db
      .prepare(
        `SELECT oas.id, oas.event_id, oas.centre_id, c.code as centre_code, oas.exam_id,
                oas.event_type, oas.event_timestamp, oas.sync_status, oas.conflict_reason, oas.synced_at
         FROM offline_audit_sync oas
         JOIN centres c ON c.id = oas.centre_id
         ORDER BY oas.synced_at DESC LIMIT ?`
      )
      .all(Math.min(Math.max(limit, 1), 500)) as Array<Record<string, unknown>>;
  }
}
