import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import {
  generateOpaqueToken,
  issueSignedCentreCredential,
  sha256Hex,
  verifySignedCentreCredentialOffline,
} from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';

export type ConnectivityMode = 'ONLINE' | 'OFFLINE_CAPABLE';
export type CentreStatus = 'active' | 'suspended';

export const MAX_REGISTERED_CENTRES = 500;
export const MAX_OFFLINE_CAPABLE_CENTRES = 100; // 20% of 500 centres

export interface CentreRecord {
  id: string;
  code: string;
  name: string;
  location: string;
  connectivityMode: ConnectivityMode;
  status: CentreStatus;
  assignedExamId: string | null;
  createdAt: string;
}

export class CentreManagementService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly audit: AuditService
  ) {}

  registerCentre(params: {
    code: string;
    name: string;
    location: string;
    connectivityMode?: ConnectivityMode;
    assignedExamId?: string | null;
    actorUserId: string;
    actorRole: string;
  }): CentreRecord {
    const mode: ConnectivityMode = params.connectivityMode ?? 'ONLINE';
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();

    runInTransaction(this.db, () => {
      const totalRow = this.db.prepare('SELECT COUNT(*) as c FROM centres').get() as { c: number };
      if (totalRow.c >= MAX_REGISTERED_CENTRES) {
        throw Object.assign(
          new Error(`Maximum configured centre limit (${MAX_REGISTERED_CENTRES}) reached.`),
          { statusCode: 409 }
        );
      }

      if (mode === 'OFFLINE_CAPABLE') {
        const offRow = this.db
          .prepare("SELECT COUNT(*) as c FROM centres WHERE connectivity_mode = 'OFFLINE_CAPABLE'")
          .get() as { c: number };
        if (offRow.c >= MAX_OFFLINE_CAPABLE_CENTRES) {
          throw Object.assign(
            new Error(`Offline-capable centre cap (${MAX_OFFLINE_CAPABLE_CENTRES}) reached (20% of 500).`),
            { statusCode: 409 }
          );
        }
      }

      this.db
        .prepare(
          `INSERT INTO centres (id, code, name, location, connectivity_mode, status, assigned_exam_id, created_at)
           VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`
        )
        .run(
          id,
          params.code.trim(),
          params.name.trim(),
          params.location.trim(),
          mode,
          params.assignedExamId ?? null,
          createdAt
        );
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      centreId: id,
      examId: params.assignedExamId ?? null,
      action: 'admin.centre.registered',
      result: 'success',
      metadata: { code: params.code.trim(), connectivityMode: mode },
    });

    return {
      id,
      code: params.code.trim(),
      name: params.name.trim(),
      location: params.location.trim(),
      connectivityMode: mode,
      status: 'active',
      assignedExamId: params.assignedExamId ?? null,
      createdAt,
    };
  }

  registerCentresBatch(params: {
    centres: Array<{
      code: string;
      name: string;
      location: string;
      connectivityMode?: ConnectivityMode;
      assignedExamId?: string | null;
    }>;
    actorUserId: string;
    actorRole: string;
  }) {
    const created: CentreRecord[] = [];
    const createdAt = new Date().toISOString();

    runInTransaction(this.db, () => {
      const existingTotal = (this.db.prepare('SELECT COUNT(*) as c FROM centres').get() as { c: number }).c;
      const existingOffline = (
        this.db
          .prepare("SELECT COUNT(*) as c FROM centres WHERE connectivity_mode = 'OFFLINE_CAPABLE'")
          .get() as { c: number }
      ).c;

      const requestedOffline = params.centres.filter((c) => c.connectivityMode === 'OFFLINE_CAPABLE').length;
      if (existingTotal + params.centres.length > MAX_REGISTERED_CENTRES) {
        throw Object.assign(
          new Error(`Batch exceeds maximum centre limit (${MAX_REGISTERED_CENTRES}).`),
          { statusCode: 409 }
        );
      }
      if (existingOffline + requestedOffline > MAX_OFFLINE_CAPABLE_CENTRES) {
        throw Object.assign(
          new Error(`Batch exceeds offline-capable centre cap (${MAX_OFFLINE_CAPABLE_CENTRES}).`),
          { statusCode: 409 }
        );
      }

      const stmt = this.db.prepare(
        `INSERT INTO centres (id, code, name, location, connectivity_mode, status, assigned_exam_id, created_at)
         VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`
      );

      for (const item of params.centres) {
        const id = crypto.randomUUID();
        const code = item.code.trim();
        const mode: ConnectivityMode = item.connectivityMode ?? 'ONLINE';
        stmt.run(id, code, item.name.trim(), item.location.trim(), mode, item.assignedExamId ?? null, createdAt);
        created.push({
          id,
          code,
          name: item.name.trim(),
          location: item.location.trim(),
          connectivityMode: mode,
          status: 'active',
          assignedExamId: item.assignedExamId ?? null,
          createdAt,
        });
      }
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: 'admin.centres.batch_registered',
      result: 'success',
      metadata: {
        count: created.length,
        offlineCount: created.filter((c) => c.connectivityMode === 'OFFLINE_CAPABLE').length,
      },
    });

    return created;
  }

  setCentreConnectivityMode(params: {
    centreId: string;
    connectivityMode: ConnectivityMode;
    actorUserId: string;
    actorRole: string;
  }) {
    runInTransaction(this.db, () => {
      const existing = this.db
        .prepare('SELECT id, connectivity_mode FROM centres WHERE id = ?')
        .get(params.centreId) as { id: string; connectivity_mode: ConnectivityMode } | undefined;
      if (!existing) {
        throw Object.assign(new Error('Centre not found.'), { statusCode: 404 });
      }
      if (existing.connectivity_mode === params.connectivityMode) return;

      if (params.connectivityMode === 'OFFLINE_CAPABLE') {
        const offCount = (
          this.db
            .prepare("SELECT COUNT(*) as c FROM centres WHERE connectivity_mode = 'OFFLINE_CAPABLE'")
            .get() as { c: number }
        ).c;
        if (offCount >= MAX_OFFLINE_CAPABLE_CENTRES) {
          throw Object.assign(
            new Error(`Cannot exceed ${MAX_OFFLINE_CAPABLE_CENTRES} offline-capable centres (20% cap).`),
            { statusCode: 409 }
          );
        }
      }

      this.db
        .prepare('UPDATE centres SET connectivity_mode = ? WHERE id = ?')
        .run(params.connectivityMode, params.centreId);
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      centreId: params.centreId,
      action: 'admin.centre.connectivity_updated',
      result: 'success',
      metadata: { connectivityMode: params.connectivityMode },
    });
  }

  setCentreStatus(params: {
    centreId: string;
    status: CentreStatus;
    actorUserId: string;
    actorRole: string;
  }) {
    const res = this.db.prepare('UPDATE centres SET status = ? WHERE id = ?').run(params.status, params.centreId);
    if (res.changes === 0) {
      throw Object.assign(new Error('Centre not found.'), { statusCode: 404 });
    }
    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      centreId: params.centreId,
      action: 'admin.centre.status_updated',
      result: 'success',
      metadata: { status: params.status },
    });
  }

  assignExamToCentre(params: {
    centreId: string;
    examId: string | null;
    actorUserId: string;
    actorRole: string;
  }) {
    const centre = this.db.prepare('SELECT id FROM centres WHERE id = ?').get(params.centreId) as
      | { id: string }
      | undefined;
    if (!centre) {
      throw Object.assign(new Error('Centre not found.'), { statusCode: 404 });
    }
    if (params.examId) {
      const exam = this.db.prepare('SELECT id FROM examinations WHERE id = ?').get(params.examId) as
        | { id: string }
        | undefined;
      if (!exam) {
        throw Object.assign(new Error('Examination not found.'), { statusCode: 404 });
      }
    }
    this.db.prepare('UPDATE centres SET assigned_exam_id = ? WHERE id = ?').run(params.examId, params.centreId);
    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      centreId: params.centreId,
      examId: params.examId,
      action: 'admin.centre.exam_assigned',
      result: 'success',
      metadata: {},
    });
  }

  listCentres(filters?: {
    connectivityMode?: ConnectivityMode;
    status?: CentreStatus;
    search?: string;
    limit?: number;
    offset?: number;
  }) {
    const clauses: string[] = [];
    const args: Array<string | number> = [];
    if (filters?.connectivityMode) {
      clauses.push('connectivity_mode = ?');
      args.push(filters.connectivityMode);
    }
    if (filters?.status) {
      clauses.push('status = ?');
      args.push(filters.status);
    }
    if (filters?.search && filters.search.trim()) {
      const term = `%${filters.search.trim()}%`;
      clauses.push('(code LIKE ? OR name LIKE ? OR location LIKE ?)');
      args.push(term, term, term);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters?.limit ?? 100, 1), 500);
    const offset = Math.max(filters?.offset ?? 0, 0);

    return this.db
      .prepare(
        `SELECT id, code, name, location, connectivity_mode, status, assigned_exam_id, created_at
         FROM centres ${where}
         ORDER BY code ASC
         LIMIT ? OFFSET ?`
      )
      .all(...args, limit, offset) as Array<{
      id: string;
      code: string;
      name: string;
      location: string;
      connectivity_mode: ConnectivityMode;
      status: CentreStatus;
      assigned_exam_id: string | null;
      created_at: string;
    }>;
  }

  getDeploymentSummary() {
    const row = this.db
      .prepare(
        `SELECT
           COUNT(*) as total_centres,
           SUM(CASE WHEN connectivity_mode = 'ONLINE' THEN 1 ELSE 0 END) as online_centres,
           SUM(CASE WHEN connectivity_mode = 'OFFLINE_CAPABLE' THEN 1 ELSE 0 END) as offline_capable_centres,
           SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) as active_centres,
           SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END) as suspended_centres
         FROM centres`
      )
      .get() as {
      total_centres: number;
      online_centres: number | null;
      offline_capable_centres: number | null;
      active_centres: number | null;
      suspended_centres: number | null;
    };

    const total = Number(row.total_centres ?? 0);
    const online = Number(row.online_centres ?? 0);
    const offline = Number(row.offline_capable_centres ?? 0);
    return {
      totalCentres: total,
      maxCentres: MAX_REGISTERED_CENTRES,
      onlineCentres: online,
      offlineCapableCentres: offline,
      targetOfflineCapableCentres: MAX_OFFLINE_CAPABLE_CENTRES,
      activeCentres: Number(row.active_centres ?? 0),
      suspendedCentres: Number(row.suspended_centres ?? 0),
      is500CentreSplitCompliant: total === 500 && offline === 100 && online === 400,
    };
  }

  issueCentreCredential(params: {
    centreId: string;
    ttlHours?: number;
    actorUserId: string;
    actorRole: string;
  }) {
    const centre = this.db
      .prepare('SELECT id, code, connectivity_mode, status FROM centres WHERE id = ?')
      .get(params.centreId) as
      | { id: string; code: string; connectivity_mode: ConnectivityMode; status: CentreStatus }
      | undefined;
    if (!centre || centre.status !== 'active') {
      throw Object.assign(new Error('Centre not found or suspended.'), { statusCode: 404 });
    }

    const ttlHours = Math.min(Math.max(params.ttlHours ?? 24 * 30, 1), 24 * 365);
    const rawSecret = `ctr_${generateOpaqueToken(32)}`;
    const secretHash = sha256Hex(rawSecret);
    const secretPrefix = rawSecret.slice(0, 10);
    const credId = crypto.randomUUID();
    const issuedAtDate = new Date();
    const expiresAtDate = new Date(issuedAtDate.getTime() + ttlHours * 3600 * 1000);
    const issuedAtSec = Math.floor(issuedAtDate.getTime() / 1000);
    const expiresAtSec = Math.floor(expiresAtDate.getTime() / 1000);

    const offlineCertB64 =
      centre.connectivity_mode === 'OFFLINE_CAPABLE'
        ? issueSignedCentreCredential(
            {
              credId,
              centreId: centre.id,
              connectivityMode: 'OFFLINE_CAPABLE',
              secretSha256: secretHash,
              issuedAt: issuedAtSec,
              expiresAt: expiresAtSec,
            },
            this.config.ed25519PrivateKeyB64
          )
        : null;

    this.db
      .prepare(
        `INSERT INTO centre_credentials (
          id, centre_id, secret_hash, secret_prefix, connectivity_mode, offline_cert_b64,
          issued_by, issued_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        credId,
        centre.id,
        secretHash,
        secretPrefix,
        centre.connectivity_mode,
        offlineCertB64,
        params.actorUserId,
        issuedAtDate.toISOString(),
        expiresAtDate.toISOString()
      );

    // Never log rawSecret! Only log credId and prefix.
    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      centreId: centre.id,
      action: 'admin.centre_credential.issued',
      result: 'success',
      metadata: {
        credentialId: credId,
        secretPrefix,
        connectivityMode: centre.connectivity_mode,
        expiresAt: expiresAtDate.toISOString(),
      },
    });

    return {
      credentialId: credId,
      centreId: centre.id,
      centreCode: centre.code,
      connectivityMode: centre.connectivity_mode,
      rawSecret,
      offlineCertB64,
      expiresAt: expiresAtDate.toISOString(),
    };
  }

  revokeCentreCredential(params: {
    credentialId: string;
    reason: string;
    actorUserId: string;
    actorRole: string;
  }) {
    const row = this.db
      .prepare('SELECT id, centre_id, revoked_at FROM centre_credentials WHERE id = ?')
      .get(params.credentialId) as { id: string; centre_id: string; revoked_at: string | null } | undefined;
    if (!row) {
      throw Object.assign(new Error('Centre credential not found.'), { statusCode: 404 });
    }
    if (!row.revoked_at) {
      this.db
        .prepare('UPDATE centre_credentials SET revoked_at = ?, revocation_reason = ? WHERE id = ?')
        .run(new Date().toISOString(), params.reason.trim(), params.credentialId);
    }

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      centreId: row.centre_id,
      action: 'admin.centre_credential.revoked',
      result: 'success',
      metadata: { credentialId: params.credentialId, reason: params.reason.trim() },
    });
  }

  verifyCentreCredentialOnline(params: { centreId: string; rawSecret: string }) {
    const candidateHash = sha256Hex(params.rawSecret);
    const nowIso = new Date().toISOString();

    const rows = this.db
      .prepare(
        `SELECT cc.id, cc.centre_id, cc.secret_hash, cc.connectivity_mode, cc.expires_at, cc.revoked_at,
                c.status as centre_status, c.code as centre_code
         FROM centre_credentials cc
         JOIN centres c ON c.id = cc.centre_id
         WHERE cc.centre_id = ? AND cc.revoked_at IS NULL AND cc.expires_at > ?`
      )
      .all(params.centreId, nowIso) as Array<{
      id: string;
      centre_id: string;
      secret_hash: string;
      connectivity_mode: ConnectivityMode;
      expires_at: string;
      revoked_at: string | null;
      centre_status: CentreStatus;
      centre_code: string;
    }>;

    const a = Buffer.from(candidateHash, 'hex');
    for (const row of rows) {
      const b = Buffer.from(row.secret_hash, 'hex');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        if (row.centre_status !== 'active') {
          this.audit.record({
            actorRole: 'system',
            centreId: params.centreId,
            action: 'centre_credential.verify',
            result: 'denied',
            metadata: { credentialId: row.id, reason: 'centre_suspended' },
          });
          throw Object.assign(new Error('Centre is suspended.'), { statusCode: 403 });
        }
        return {
          valid: true,
          credentialId: row.id,
          centreId: row.centre_id,
          centreCode: row.centre_code,
          connectivityMode: row.connectivity_mode,
          expiresAt: row.expires_at,
        };
      }
    }

    this.audit.record({
      actorRole: 'system',
      centreId: params.centreId,
      action: 'centre_credential.verify',
      result: 'denied',
      metadata: { reason: 'invalid_expired_or_cross_centre_credential' },
    });
    throw Object.assign(new Error('Invalid, expired, revoked, or mismatched centre credential.'), {
      statusCode: 403,
    });
  }

  verifyCentreCredentialOffline(params: {
    signedCertToken: string;
    rawSecret: string;
    expectedCentreId: string;
    revokedCredentialIds?: Set<string>;
    nowEpochSec?: number;
  }) {
    const cert = verifySignedCentreCredentialOffline(
      params.signedCertToken,
      params.rawSecret,
      params.expectedCentreId,
      this.config.ed25519PublicKeyB64,
      params.nowEpochSec
    );
    if (params.revokedCredentialIds?.has(cert.credId)) {
      throw new Error('Centre credential is revoked.');
    }
    return cert;
  }

  listCentreCredentials(centreId?: string) {
    const sql = centreId
      ? `SELECT cc.id, cc.centre_id, c.code as centre_code, cc.secret_prefix, cc.connectivity_mode,
                cc.issued_at, cc.expires_at, cc.revoked_at, cc.revocation_reason,
                CASE WHEN cc.offline_cert_b64 IS NOT NULL THEN 1 ELSE 0 END as has_offline_cert
         FROM centre_credentials cc
         JOIN centres c ON c.id = cc.centre_id
         WHERE cc.centre_id = ?
         ORDER BY cc.issued_at DESC`
      : `SELECT cc.id, cc.centre_id, c.code as centre_code, cc.secret_prefix, cc.connectivity_mode,
                cc.issued_at, cc.expires_at, cc.revoked_at, cc.revocation_reason,
                CASE WHEN cc.offline_cert_b64 IS NOT NULL THEN 1 ELSE 0 END as has_offline_cert
         FROM centre_credentials cc
         JOIN centres c ON c.id = cc.centre_id
         ORDER BY cc.issued_at DESC LIMIT 200`;
    return (centreId ? this.db.prepare(sql).all(centreId) : this.db.prepare(sql).all()) as Array<
      Record<string, unknown>
    >;
  }
}
