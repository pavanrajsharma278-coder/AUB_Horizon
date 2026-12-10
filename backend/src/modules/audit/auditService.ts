import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { sha256Hex } from '../../crypto/cryptoService.js';

const SENSITIVE_KEY_PATTERNS = [
  /password/i,
  /otp/i,
  /secret/i,
  /private.?key/i,
  /kek/i,
  /dek/i,
  /encryption.?key/i,
  /plaintext/i,
  /paper.?content/i,
  /mfa.?code/i,
  /session.?token/i,
  /cookie/i,
  /authorization/i,
];

function redactMetadata(input: unknown): unknown {
  if (input === null || input === undefined) return null;
  if (typeof input !== 'object') return input;
  if (Array.isArray(input)) return input.map(redactMetadata);

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    if (SENSITIVE_KEY_PATTERNS.some((re) => re.test(k))) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactMetadata(v);
    }
  }
  return out;
}

export interface AuditEventInput {
  actorUserId?: string | null;
  actorRole?: string | null;
  examId?: string | null;
  centreId?: string | null;
  action: string;
  result: 'success' | 'failure' | 'denied';
  metadata?: Record<string, unknown>;
}

export class AuditService {
  constructor(private readonly db: DatabaseSync) {}

  record(event: AuditEventInput): string {
    const eventId = crypto.randomUUID();
    const timestamp = new Date().toISOString();
    const sanitizedMeta = redactMetadata(event.metadata ?? {});
    const metadataJson = JSON.stringify(sanitizedMeta);

    const lastRow = this.db
      .prepare('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1')
      .get() as { entry_hash: string } | undefined;

    const prevHash = lastRow?.entry_hash ?? 'GENESIS';
    const canonicalPayload = JSON.stringify({
      eventId,
      timestamp,
      actorUserId: event.actorUserId ?? null,
      actorRole: event.actorRole ?? null,
      examId: event.examId ?? null,
      centreId: event.centreId ?? null,
      action: event.action,
      result: event.result,
      metadataJson,
      prevHash,
    });
    const entryHash = sha256Hex(canonicalPayload);

    this.db
      .prepare(
        `INSERT INTO audit_logs (
          event_id, timestamp, actor_user_id, actor_role, exam_id, centre_id,
          action, result, metadata_json, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        eventId,
        timestamp,
        event.actorUserId ?? null,
        event.actorRole ?? null,
        event.examId ?? null,
        event.centreId ?? null,
        event.action,
        event.result,
        metadataJson,
        prevHash,
        entryHash
      );

    return eventId;
  }

  verifyChain(): { valid: boolean; totalRecords: number; brokenAtId?: number } {
    const rows = this.db
      .prepare('SELECT * FROM audit_logs ORDER BY id ASC')
      .all() as Array<{
      id: number;
      event_id: string;
      timestamp: string;
      actor_user_id: string | null;
      actor_role: string | null;
      exam_id: string | null;
      centre_id: string | null;
      action: string;
      result: string;
      metadata_json: string;
      prev_hash: string;
      entry_hash: string;
    }>;

    let expectedPrev = 'GENESIS';
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, totalRecords: rows.length, brokenAtId: row.id };
      }
      const canonicalPayload = JSON.stringify({
        eventId: row.event_id,
        timestamp: row.timestamp,
        actorUserId: row.actor_user_id,
        actorRole: row.actor_role,
        examId: row.exam_id,
        centreId: row.centre_id,
        action: row.action,
        result: row.result,
        metadataJson: row.metadata_json,
        prevHash: row.prev_hash,
      });
      const recomputed = sha256Hex(canonicalPayload);
      if (recomputed !== row.entry_hash) {
        return { valid: false, totalRecords: rows.length, brokenAtId: row.id };
      }
      expectedPrev = row.entry_hash;
    }

    return { valid: true, totalRecords: rows.length };
  }

  listRecent(limit = 100, offset = 0) {
    return this.db
      .prepare(
        `SELECT id, event_id, timestamp, actor_user_id, actor_role, exam_id, centre_id,
                action, result, metadata_json, prev_hash, entry_hash
         FROM audit_logs
         ORDER BY id DESC
         LIMIT ? OFFSET ?`
      )
      .all(limit, offset);
  }
}
