import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { NotificationService, ThreatSeverity } from './notificationService.js';

export type PaperLifecycleState =
  | 'DRAFT'
  | 'ENCRYPTED'
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'RELEASE_AUTHORIZED'
  | 'ACTIVE'
  | 'SUSPICIOUS'
  | 'LOCKDOWN'
  | 'UNDER_INVESTIGATION'
  | 'RECOVERY_PENDING'
  | 'REAUTHORIZED'
  | 'COMPLETED';

export const LOCKED_PAPER_STATES: ReadonlySet<PaperLifecycleState> = new Set([
  'SUSPICIOUS',
  'LOCKDOWN',
  'UNDER_INVESTIGATION',
  'RECOVERY_PENDING',
  'COMPLETED',
]);

export const TRUSTEE_RECOVERY_QUORUM = 3;

export interface RecordIncidentInput {
  severity: ThreatSeverity;
  examId?: string | null;
  paperVersionId?: string | null;
  actorUserId?: string | null;
  actorRole?: string | null;
  sessionId?: string | null;
  sourceMetadata?: Record<string, unknown>;
  detectionRule: string;
  riskScore: number;
  reason: string;
  terminateSuspiciousSession?: boolean;
  revokeUserTokens?: boolean;
}

export class LockdownService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService,
    private readonly notifications: NotificationService
  ) {}

  private generateIncidentId(): string {
    const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    const suffix = crypto.randomBytes(3).toString('hex').toUpperCase();
    return `INC-${stamp}-${suffix}`;
  }

  /**
   * Executes automated containment according to severity.
   * For CRITICAL severity, enforces full Emergency Lockdown across backend state:
   * - Locks paper_versions (LOCKDOWN), preserving .enc blobs and trustee_votes
   * - Revokes all active exam_access_tokens for the affected exam
   * - Terminates suspicious sessions
   * - Creates immutable security_incidents forensic record + audit entry
   * - Dispatches multi-channel notifications
   */
  async handleDetectedEvent(input: RecordIncidentInput) {
    const nowIso = new Date().toISOString();
    const incidentId = this.generateIncidentId();
    const rowId = crypto.randomUUID();

    const { resolvedExamId, resolvedPaperVersionId, actionsTaken, containmentStatus } = runInTransaction(
      this.db,
      () => {
        let examId = input.examId ?? null;
        let paperVersionId = input.paperVersionId ?? null;

        if (examId && !paperVersionId) {
          const cur = this.db
            .prepare(
              `SELECT pv.id FROM paper_versions pv
               JOIN question_papers qp ON qp.id = pv.paper_id
               WHERE qp.exam_id = ? AND pv.is_current = 1`
            )
            .get(examId) as { id: string } | undefined;
          paperVersionId = cur?.id ?? null;
        }

        const actions: string[] = [];
        let status: 'monitoring' | 'restricted' | 'lockdown_active' | 'resolved' = 'monitoring';

        if (input.severity === 'MEDIUM') {
          status = 'restricted';
          actions.push('security_alert_raised', 'administrator_notified');
        }

        if (input.severity === 'HIGH') {
          status = 'restricted';
          actions.push('high_severity_alert_raised');

          if (input.terminateSuspiciousSession && input.sessionId) {
            this.db
              .prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
              .run(nowIso, input.sessionId);
            actions.push('suspicious_session_terminated');
          }
          if (input.revokeUserTokens && input.actorUserId) {
            this.db
              .prepare('UPDATE exam_access_tokens SET revoked_at = ? WHERE student_user_id = ? AND revoked_at IS NULL')
              .run(nowIso, input.actorUserId);
            actions.push('actor_exam_tokens_revoked');
          }
          if (paperVersionId) {
            const pv = this.db
              .prepare('SELECT lifecycle_state FROM paper_versions WHERE id = ?')
              .get(paperVersionId) as { lifecycle_state: PaperLifecycleState } | undefined;
            if (pv && pv.lifecycle_state !== 'LOCKDOWN' && pv.lifecycle_state !== 'UNDER_INVESTIGATION') {
              this.db
                .prepare("UPDATE paper_versions SET lifecycle_state = 'SUSPICIOUS' WHERE id = ?")
                .run(paperVersionId);
              actions.push('paper_marked_suspicious');
            }
          }
        }

        if (input.severity === 'CRITICAL') {
          status = 'lockdown_active';
          actions.push(
            'emergency_lockdown_activated',
            'new_paper_access_suspended',
            'paper_decryption_disabled',
            'encrypted_files_preserved',
            'approval_records_preserved',
            'forensic_logs_preserved'
          );

          if (paperVersionId) {
            this.db
              .prepare(
                `UPDATE paper_versions
                 SET lifecycle_state = 'LOCKDOWN', lockdown_incident_id = ?
                 WHERE id = ?`
              )
              .run(incidentId, paperVersionId);
            actions.push('paper_version_locked');
          } else {
            // Fail-closed: if critical incident isn't tied to one version, lock all currently active/released papers
            this.db
              .prepare(
                `UPDATE paper_versions
                 SET lifecycle_state = 'LOCKDOWN', lockdown_incident_id = ?
                 WHERE is_current = 1 AND lifecycle_state IN ('ENCRYPTED', 'PENDING_APPROVAL', 'APPROVED', 'RELEASE_AUTHORIZED', 'ACTIVE', 'REAUTHORIZED', 'SUSPICIOUS')`
              )
              .run(incidentId);
            actions.push('all_active_papers_locked_fail_closed');
          }

          if (examId) {
            const tokRes = this.db
              .prepare('UPDATE exam_access_tokens SET revoked_at = ? WHERE exam_id = ? AND revoked_at IS NULL')
              .run(nowIso, examId);
            actions.push(`active_exam_tokens_revoked:${tokRes.changes}`);
          } else {
            const tokRes = this.db
              .prepare('UPDATE exam_access_tokens SET revoked_at = ? WHERE revoked_at IS NULL')
              .run(nowIso);
            actions.push(`all_active_exam_tokens_revoked:${tokRes.changes}`);
          }

          if (input.sessionId) {
            this.db
              .prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
              .run(nowIso, input.sessionId);
            actions.push('suspicious_session_terminated');
          } else if (input.actorUserId && input.actorRole !== 'trustee' && input.actorRole !== 'admin') {
            this.db
              .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
              .run(nowIso, input.actorUserId);
            actions.push('actor_sessions_terminated');
          }
        }

        this.db
          .prepare(
            `INSERT INTO security_incidents (
              id, incident_id, severity, exam_id, paper_version_id, actor_user_id, actor_role,
              session_id, source_metadata_json, detection_rule, risk_score, reason,
              containment_status, actions_taken_json, investigation_status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)`
          )
          .run(
            rowId,
            incidentId,
            input.severity,
            examId,
            paperVersionId,
            input.actorUserId ?? null,
            input.actorRole ?? null,
            input.sessionId ?? null,
            JSON.stringify(input.sourceMetadata ?? {}),
            input.detectionRule,
            Math.max(0, Math.min(100, Math.round(input.riskScore))),
            input.reason,
            status,
            JSON.stringify(actions),
            nowIso,
            nowIso
          );

        this.audit.record({
          actorUserId: input.actorUserId ?? null,
          actorRole: input.actorRole ?? 'system',
          examId,
          action:
            input.severity === 'CRITICAL'
              ? 'security.emergency_lockdown'
              : `security.incident.${input.severity.toLowerCase()}`,
          result: input.severity === 'LOW' ? 'success' : 'denied',
          metadata: {
            incidentId,
            paperVersionId,
            detectionRule: input.detectionRule,
            riskScore: input.riskScore,
            containmentStatus: status,
            actionsTaken: actions,
          },
        });

        return {
          resolvedExamId: examId,
          resolvedPaperVersionId: paperVersionId,
          actionsTaken: actions,
          containmentStatus: status,
        };
      }
    );

    await this.notifications.dispatchIncidentAlerts({
      incidentId,
      severity: input.severity,
      examId: resolvedExamId,
      paperVersionId: resolvedPaperVersionId,
      reason: input.reason,
    });

    return {
      incidentId,
      severity: input.severity,
      examId: resolvedExamId,
      paperVersionId: resolvedPaperVersionId,
      containmentStatus,
      actionsTaken,
      createdAt: nowIso,
    };
  }

  /**
   * Synchronous helper for transactional lockdown during integrity verification failures.
   */
  triggerLockdownSync(input: Omit<RecordIncidentInput, 'severity' | 'riskScore'>) {
    const nowIso = new Date().toISOString();
    const incidentId = this.generateIncidentId();
    const rowId = crypto.randomUUID();

    const { examId, paperVersionId, actions } = runInTransaction(this.db, () => {
      const eId = input.examId ?? null;
      let pvId = input.paperVersionId ?? null;
      if (eId && !pvId) {
        const cur = this.db
          .prepare(
            `SELECT pv.id FROM paper_versions pv
             JOIN question_papers qp ON qp.id = pv.paper_id
             WHERE qp.exam_id = ? AND pv.is_current = 1`
          )
          .get(eId) as { id: string } | undefined;
        pvId = cur?.id ?? null;
      }

      const actionsList = [
        'emergency_lockdown_activated',
        'integrity_verification_failed',
        'new_paper_access_suspended',
        'paper_decryption_disabled',
        'encrypted_files_preserved',
        'approval_records_preserved',
      ];

      if (pvId) {
        this.db
          .prepare(
            "UPDATE paper_versions SET lifecycle_state = 'LOCKDOWN', lockdown_incident_id = ? WHERE id = ?"
          )
          .run(incidentId, pvId);
      }

      if (eId) {
        const tokRes = this.db
          .prepare('UPDATE exam_access_tokens SET revoked_at = ? WHERE exam_id = ? AND revoked_at IS NULL')
          .run(nowIso, eId);
        actionsList.push(`active_exam_tokens_revoked:${tokRes.changes}`);
      }

      this.db
        .prepare(
          `INSERT INTO security_incidents (
            id, incident_id, severity, exam_id, paper_version_id, actor_user_id, actor_role,
            session_id, source_metadata_json, detection_rule, risk_score, reason,
            containment_status, actions_taken_json, investigation_status, created_at, updated_at
          ) VALUES (?, ?, 'CRITICAL', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'lockdown_active', ?, 'open', ?, ?)`
        )
        .run(
          rowId,
          incidentId,
          eId,
          pvId,
          input.actorUserId ?? null,
          input.actorRole ?? 'system',
          input.sessionId ?? null,
          JSON.stringify(input.sourceMetadata ?? {}),
          input.detectionRule,
          100,
          input.reason,
          JSON.stringify(actionsList),
          nowIso,
          nowIso
        );

      this.audit.record({
        actorUserId: input.actorUserId ?? null,
        actorRole: input.actorRole ?? 'system',
        examId: eId,
        action: 'security.emergency_lockdown',
        result: 'denied',
        metadata: {
          incidentId,
          paperVersionId: pvId,
          detectionRule: input.detectionRule,
          actionsTaken: actionsList,
        },
      });

      return { examId: eId, paperVersionId: pvId, actions: actionsList };
    });

    void this.notifications.dispatchIncidentAlerts({
      incidentId,
      severity: 'CRITICAL',
      examId,
      paperVersionId,
      reason: input.reason,
    });

    return { incidentId, examId, paperVersionId, actionsTaken: actions };
  }

  getPaperLockState(examId: string): {
    paperVersionId: string;
    lifecycleState: PaperLifecycleState;
    lockdownIncidentId: string | null;
    compromisedAt: string | null;
  } | null {
    const row = this.db
      .prepare(
        `SELECT pv.id as paper_version_id, pv.lifecycle_state, pv.lockdown_incident_id, pv.compromised_at
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         WHERE qp.exam_id = ? AND pv.is_current = 1`
      )
      .get(examId) as
      | {
          paper_version_id: string;
          lifecycle_state: PaperLifecycleState;
          lockdown_incident_id: string | null;
          compromised_at: string | null;
        }
      | undefined;

    if (!row) return null;
    return {
      paperVersionId: row.paper_version_id,
      lifecycleState: row.lifecycle_state,
      lockdownIncidentId: row.lockdown_incident_id,
      compromisedAt: row.compromised_at,
    };
  }

  /**
   * Admin starts investigation: transitions LOCKDOWN -> UNDER_INVESTIGATION (still locked!).
   * Admin CANNOT unlock directly.
   */
  beginInvestigation(params: { incidentId: string; adminUserId: string; notes: string }) {
    const nowIso = new Date().toISOString();
    return runInTransaction(this.db, () => {
      const inc = this.db
        .prepare('SELECT * FROM security_incidents WHERE incident_id = ?')
        .get(params.incidentId) as
        | {
            incident_id: string;
            paper_version_id: string | null;
            exam_id: string | null;
            investigation_status: string;
          }
        | undefined;

      if (!inc) {
        throw Object.assign(new Error('Security incident not found.'), { statusCode: 404 });
      }
      if (inc.investigation_status === 'resolved' || inc.investigation_status === 'compromised_replaced') {
        throw Object.assign(new Error('Incident investigation is already closed.'), { statusCode: 409 });
      }

      this.db
        .prepare(
          `UPDATE security_incidents
           SET investigation_status = 'investigating',
               investigation_notes = ?,
               investigated_by = ?,
               updated_at = ?
           WHERE incident_id = ?`
        )
        .run(params.notes.trim(), params.adminUserId, nowIso, params.incidentId);

      if (inc.paper_version_id) {
        this.db
          .prepare(
            `UPDATE paper_versions SET lifecycle_state = 'UNDER_INVESTIGATION'
             WHERE id = ? AND lifecycle_state IN ('SUSPICIOUS', 'LOCKDOWN')`
          )
          .run(inc.paper_version_id);
      }

      this.audit.record({
        actorUserId: params.adminUserId,
        actorRole: 'admin',
        examId: inc.exam_id,
        action: 'incident.investigation_started',
        result: 'success',
        metadata: { incidentId: params.incidentId },
      });

      return { incidentId: params.incidentId, investigationStatus: 'investigating' };
    });
  }

  /**
   * Admin submits documented investigation outcome to request Trustee Recovery Quorum.
   * Paper stays locked (RECOVERY_PENDING) until 3-of-5 independent trustees vote!
   */
  submitRecoveryRequest(params: { incidentId: string; adminUserId: string; outcomeSummary: string }) {
    const nowIso = new Date().toISOString();
    return runInTransaction(this.db, () => {
      const inc = this.db
        .prepare('SELECT * FROM security_incidents WHERE incident_id = ?')
        .get(params.incidentId) as
        | {
            incident_id: string;
            paper_version_id: string | null;
            exam_id: string | null;
            investigation_status: string;
          }
        | undefined;

      if (!inc) {
        throw Object.assign(new Error('Security incident not found.'), { statusCode: 404 });
      }
      if (!inc.paper_version_id || !inc.exam_id) {
        throw Object.assign(new Error('Incident is not bound to an examination paper version.'), {
          statusCode: 400,
        });
      }

      this.db
        .prepare(
          `UPDATE security_incidents
           SET investigation_status = 'recovery_pending',
               investigation_outcome = ?,
               investigated_by = ?,
               updated_at = ?
           WHERE incident_id = ?`
        )
        .run(params.outcomeSummary.trim(), params.adminUserId, nowIso, params.incidentId);

      this.db
        .prepare("UPDATE paper_versions SET lifecycle_state = 'RECOVERY_PENDING' WHERE id = ?")
        .run(inc.paper_version_id);

      this.audit.record({
        actorUserId: params.adminUserId,
        actorRole: 'admin',
        examId: inc.exam_id,
        action: 'incident.recovery_requested',
        result: 'success',
        metadata: { incidentId: params.incidentId, paperVersionId: inc.paper_version_id },
      });

      return {
        incidentId: params.incidentId,
        investigationStatus: 'recovery_pending',
        paperState: 'RECOVERY_PENDING',
        requiredTrusteeApprovals: TRUSTEE_RECOVERY_QUORUM,
      };
    });
  }

  /**
   * Only 3-of-5 independent trustees can unlock a paper in RECOVERY_PENDING (or mark compromised).
   * Prevents ordinary administrators from bypassing LOCKDOWN.
   */
  castRecoveryVote(params: {
    incidentId: string;
    trusteeUserId: string;
    decision: 'reauthorize' | 'replace_compromised';
    rationale?: string;
  }) {
    const nowIso = new Date().toISOString();

    const outcome = runInTransaction(this.db, () => {
      const trustee = this.db
        .prepare(
          `SELECT t.id, t.slot_number, t.status
           FROM trustees t
           JOIN users u ON u.id = t.user_id
           WHERE t.user_id = ? AND u.role = 'trustee' AND u.status = 'active'`
        )
        .get(params.trusteeUserId) as { id: string; slot_number: number; status: string } | undefined;

      if (!trustee || trustee.status !== 'active') {
        return { ok: false as const, statusCode: 403, message: 'Active trustee authorization required.' };
      }

      const inc = this.db
        .prepare('SELECT * FROM security_incidents WHERE incident_id = ?')
        .get(params.incidentId) as
        | {
            incident_id: string;
            exam_id: string | null;
            paper_version_id: string | null;
            investigation_status: string;
          }
        | undefined;

      if (!inc || !inc.exam_id || !inc.paper_version_id) {
        return { ok: false as const, statusCode: 404, message: 'Recoverable incident not found.' };
      }

      if (inc.investigation_status !== 'recovery_pending') {
        return {
          ok: false as const,
          statusCode: 409,
          message: 'Documented administrator recovery review is required before trustee recovery voting.',
        };
      }

      const existing = this.db
        .prepare('SELECT id FROM incident_recovery_approvals WHERE incident_id = ? AND trustee_id = ?')
        .get(params.incidentId, trustee.id);
      if (existing) {
        return {
          ok: false as const,
          statusCode: 409,
          message: 'Duplicate recovery vote rejected.',
        };
      }

      this.db
        .prepare(
          `INSERT INTO incident_recovery_approvals (
            id, incident_id, exam_id, paper_version_id, trustee_id, decision, rationale, voted_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          crypto.randomUUID(),
          params.incidentId,
          inc.exam_id,
          inc.paper_version_id,
          trustee.id,
          params.decision,
          params.rationale?.slice(0, 300) ?? null,
          nowIso
        );

      const counts = this.db
        .prepare(
          `SELECT
             SUM(CASE WHEN ira.decision = 'reauthorize' THEN 1 ELSE 0 END) as reauth_cnt,
             SUM(CASE WHEN ira.decision = 'replace_compromised' THEN 1 ELSE 0 END) as replace_cnt
           FROM incident_recovery_approvals ira
           JOIN trustees t ON t.id = ira.trustee_id
           WHERE ira.incident_id = ? AND t.status = 'active'`
        )
        .get(params.incidentId) as { reauth_cnt: number | null; replace_cnt: number | null };

      const reauthCount = Number(counts.reauth_cnt ?? 0);
      const replaceCount = Number(counts.replace_cnt ?? 0);

      let finalPaperState: PaperLifecycleState = 'RECOVERY_PENDING';
      let finalIncidentStatus = 'recovery_pending';

      if (reauthCount >= TRUSTEE_RECOVERY_QUORUM) {
        finalPaperState = 'REAUTHORIZED';
        finalIncidentStatus = 'resolved';
        this.db
          .prepare(
            "UPDATE paper_versions SET lifecycle_state = 'REAUTHORIZED', lockdown_incident_id = NULL WHERE id = ?"
          )
          .run(inc.paper_version_id);
        this.db
          .prepare(
            `UPDATE security_incidents
             SET containment_status = 'resolved', investigation_status = 'resolved', updated_at = ?
             WHERE incident_id = ?`
          )
          .run(nowIso, params.incidentId);
      } else if (replaceCount >= TRUSTEE_RECOVERY_QUORUM) {
        finalPaperState = 'LOCKDOWN';
        finalIncidentStatus = 'compromised_replaced';
        this.db
          .prepare("UPDATE paper_versions SET compromised_at = ?, lifecycle_state = 'LOCKDOWN' WHERE id = ?")
          .run(nowIso, inc.paper_version_id);
        this.db
          .prepare(
            `UPDATE release_requests SET status = 'invalidated'
             WHERE paper_version_id = ? AND status IN ('pending', 'authorized')`
          )
          .run(inc.paper_version_id);
        this.db
          .prepare(
            `UPDATE security_incidents
             SET containment_status = 'resolved', investigation_status = 'compromised_replaced', updated_at = ?
             WHERE incident_id = ?`
          )
          .run(nowIso, params.incidentId);
      }

      this.audit.record({
        actorUserId: params.trusteeUserId,
        actorRole: 'trustee',
        examId: inc.exam_id,
        action: `incident.recovery_vote.${params.decision}`,
        result: 'success',
        metadata: {
          incidentId: params.incidentId,
          trusteeSlot: trustee.slot_number,
          reauthCount,
          replaceCount,
          finalPaperState,
          finalIncidentStatus,
        },
      });

      return {
        ok: true as const,
        data: {
          incidentId: params.incidentId,
          reauthorizeCount: reauthCount,
          replaceCompromisedCount: replaceCount,
          requiredApprovals: TRUSTEE_RECOVERY_QUORUM,
          paperState: finalPaperState,
          investigationStatus: finalIncidentStatus,
        },
      };
    });

    if (!outcome.ok) {
      throw Object.assign(new Error(outcome.message), { statusCode: outcome.statusCode });
    }
    return outcome.data;
  }

  listIncidents(limit = 50) {
    return this.db
      .prepare(
        `SELECT si.*, e.exam_code, e.title as exam_title,
                pv.version_number as paper_version_number, pv.lifecycle_state as paper_lifecycle_state,
                (SELECT COUNT(*) FROM incident_recovery_approvals ira
                 WHERE ira.incident_id = si.incident_id AND ira.decision = 'reauthorize') as reauth_votes,
                (SELECT COUNT(*) FROM incident_recovery_approvals ira
                 WHERE ira.incident_id = si.incident_id AND ira.decision = 'replace_compromised') as replace_votes
         FROM security_incidents si
         LEFT JOIN examinations e ON e.id = si.exam_id
         LEFT JOIN paper_versions pv ON pv.id = si.paper_version_id
         ORDER BY si.created_at DESC LIMIT ?`
      )
      .all(limit);
  }
}
