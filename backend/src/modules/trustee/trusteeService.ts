import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import { signEd25519Payload, verifyEd25519Payload } from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import {
  LOCKED_PAPER_STATES,
  type LockdownService,
  type PaperLifecycleState,
} from '../security/lockdownService.js';

export const TRUSTEE_REQUIRED_APPROVALS = 3;
export const TOTAL_TRUSTEE_SLOTS = 5;

export interface ReleaseRequestRow {
  id: string;
  exam_id: string;
  paper_version_id: string;
  paper_sha256: string;
  session_identifier: string;
  required_approvals: number;
  status: 'pending' | 'authorized' | 'rejected' | 'expired' | 'invalidated';
  expires_at: string;
  authorized_at: string | null;
  ed25519_release_signature: string | null;
  created_by: string;
  created_at: string;
}

export class TrusteeService {
  private lockdown?: LockdownService;

  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly audit: AuditService
  ) {}

  attachLockdownService(lockdown: LockdownService): void {
    this.lockdown = lockdown;
  }

  createReleaseRequest(params: {
    examId: string;
    sessionIdentifier: string;
    expiresInMinutes?: number;
    actorUserId: string;
    actorRole: string;
  }) {
    const expiresMinutes = Math.max(15, Math.min(1440, params.expiresInMinutes ?? 240));
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt = new Date(now.getTime() + expiresMinutes * 60 * 1000).toISOString();

    return runInTransaction(this.db, () => {
      const exam = this.db.prepare('SELECT id, title, subject_name FROM examinations WHERE id = ?').get(
        params.examId
      ) as { id: string; title: string; subject_name: string } | undefined;
      if (!exam) {
        throw Object.assign(new Error('Examination not found.'), { statusCode: 404 });
      }

      const paperVer = this.db
        .prepare(
          `SELECT pv.id, pv.version_number, pv.plaintext_sha256, pv.lifecycle_state, pv.compromised_at
           FROM paper_versions pv
           JOIN question_papers qp ON qp.id = pv.paper_id
           WHERE qp.exam_id = ? AND pv.is_current = 1`
        )
        .get(params.examId) as
        | {
            id: string;
            version_number: number;
            plaintext_sha256: string;
            lifecycle_state: PaperLifecycleState;
            compromised_at: string | null;
          }
        | undefined;

      if (!paperVer) {
        throw Object.assign(new Error('Cannot create release request: no encrypted question paper uploaded.'), {
          statusCode: 400,
        });
      }

      if (paperVer.compromised_at !== null || LOCKED_PAPER_STATES.has(paperVer.lifecycle_state)) {
        throw Object.assign(
          new Error(`Cannot create release request: paper is in '${paperVer.lifecycle_state}' security hold.`),
          { statusCode: 423 }
        );
      }

      // Transition paper lifecycle state to PENDING_APPROVAL
      this.db
        .prepare("UPDATE paper_versions SET lifecycle_state = 'PENDING_APPROVAL' WHERE id = ?")
        .run(paperVer.id);

      // Invalidate previous pending requests for the same exam before issuing a fresh request
      this.db
        .prepare(
          `UPDATE release_requests SET status = 'invalidated'
           WHERE exam_id = ? AND status = 'pending'`
        )
        .run(params.examId);

      const requestId = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO release_requests (
            id, exam_id, paper_version_id, paper_sha256, session_identifier,
            required_approvals, status, expires_at, authorized_at, ed25519_release_signature,
            created_by, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, ?, ?)`
        )
        .run(
          requestId,
          params.examId,
          paperVer.id,
          paperVer.plaintext_sha256,
          params.sessionIdentifier.trim(),
          TRUSTEE_REQUIRED_APPROVALS,
          expiresAt,
          params.actorUserId,
          nowIso
        );

      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: params.actorRole,
        examId: params.examId,
        action: 'release_request.created',
        result: 'success',
        metadata: {
          releaseRequestId: requestId,
          paperVersionId: paperVer.id,
          versionNumber: paperVer.version_number,
          paperSha256: paperVer.plaintext_sha256,
          sessionIdentifier: params.sessionIdentifier.trim(),
          expiresAt,
        },
      });

      return {
        id: requestId,
        examId: params.examId,
        paperVersionId: paperVer.id,
        versionNumber: paperVer.version_number,
        paperSha256: paperVer.plaintext_sha256,
        sessionIdentifier: params.sessionIdentifier.trim(),
        requiredApprovals: TRUSTEE_REQUIRED_APPROVALS,
        status: 'pending' as const,
        expiresAt,
      };
    });
  }

  castVote(params: {
    releaseRequestId: string;
    trusteeUserId: string;
    decision: 'approve' | 'reject';
    comment?: string;
    now?: Date;
  }) {
    const nowIso = (params.now ?? new Date()).toISOString();

    const result = runInTransaction(this.db, () => {
      const trustee = this.db
        .prepare(
          `SELECT t.id, t.slot_number, t.status, u.full_name
           FROM trustees t
           JOIN users u ON u.id = t.user_id
           WHERE t.user_id = ? AND u.role = 'trustee' AND u.status = 'active'`
        )
        .get(params.trusteeUserId) as
        | { id: string; slot_number: number; status: string; full_name: string }
        | undefined;

      if (!trustee || trustee.status !== 'active') {
        this.audit.record({
          actorUserId: params.trusteeUserId,
          actorRole: 'trustee',
          action: 'trustee.vote',
          result: 'denied',
          metadata: { reason: 'unauthorized_or_suspended_trustee', releaseRequestId: params.releaseRequestId },
        });
        return { ok: false as const, statusCode: 403, message: 'Forbidden: active trustee authorization required.' };
      }

      const reqRow = this.db
        .prepare('SELECT * FROM release_requests WHERE id = ?')
        .get(params.releaseRequestId) as ReleaseRequestRow | undefined;

      if (!reqRow) {
        return { ok: false as const, statusCode: 404, message: 'Release request not found.' };
      }

      if (reqRow.status === 'invalidated') {
        return {
          ok: false as const,
          statusCode: 409,
          message: 'Release request was invalidated (paper version changed or superseded).',
        };
      }

      if (reqRow.status === 'expired' || reqRow.expires_at <= nowIso) {
        if (reqRow.status === 'pending') {
          this.db.prepare("UPDATE release_requests SET status = 'expired' WHERE id = ?").run(reqRow.id);
        }
        this.audit.record({
          actorUserId: params.trusteeUserId,
          actorRole: 'trustee',
          examId: reqRow.exam_id,
          action: 'trustee.vote',
          result: 'denied',
          metadata: { reason: 'release_request_expired', releaseRequestId: reqRow.id },
        });
        return {
          ok: false as const,
          statusCode: 410,
          message: 'Release request has expired and cannot be voted on.',
        };
      }

      if (reqRow.status === 'rejected') {
        return { ok: false as const, statusCode: 409, message: 'Release request has already been rejected.' };
      }

      // Verify paper version has not been modified/substituted since request creation
      const currentPaperVer = this.db
        .prepare(
          `SELECT pv.id, pv.plaintext_sha256
           FROM paper_versions pv
           JOIN question_papers qp ON qp.id = pv.paper_id
           WHERE qp.exam_id = ? AND pv.is_current = 1`
        )
        .get(reqRow.exam_id) as { id: string; plaintext_sha256: string } | undefined;

      if (
        !currentPaperVer ||
        currentPaperVer.id !== reqRow.paper_version_id ||
        currentPaperVer.plaintext_sha256 !== reqRow.paper_sha256
      ) {
        this.db.prepare("UPDATE release_requests SET status = 'invalidated' WHERE id = ?").run(reqRow.id);
        this.audit.record({
          actorUserId: params.trusteeUserId,
          actorRole: 'trustee',
          examId: reqRow.exam_id,
          action: 'trustee.vote',
          result: 'denied',
          metadata: { reason: 'paper_version_mismatch_invalidated', releaseRequestId: reqRow.id },
        });
        return {
          ok: false as const,
          statusCode: 409,
          message: 'Question paper was modified; this release request has been invalidated.',
        };
      }

      // Prevent duplicate votes by the same trustee on the same release request
      const existingVote = this.db
        .prepare('SELECT id, decision FROM trustee_votes WHERE release_request_id = ? AND trustee_id = ?')
        .get(reqRow.id, trustee.id) as { id: string; decision: string } | undefined;

      if (existingVote) {
        this.audit.record({
          actorUserId: params.trusteeUserId,
          actorRole: 'trustee',
          examId: reqRow.exam_id,
          action: 'trustee.vote',
          result: 'denied',
          metadata: {
            reason: 'duplicate_vote_rejected',
            releaseRequestId: reqRow.id,
            trusteeId: trustee.id,
          },
        });
        return {
          ok: false as const,
          statusCode: 409,
          message: 'Duplicate vote rejected: you have already voted on this request.',
        };
      }

      const voteId = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO trustee_votes (
            id, release_request_id, trustee_id, paper_version_id, paper_sha256,
            decision, comment, voted_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          voteId,
          reqRow.id,
          trustee.id,
          reqRow.paper_version_id,
          reqRow.paper_sha256,
          params.decision,
          params.comment?.slice(0, 300) ?? null,
          nowIso
        );

      // Authoritative backend quorum tally (only active trustees, matching paper version + hash)
      const tally = this.computeQuorumTally(reqRow.id, reqRow.paper_version_id, reqRow.paper_sha256);

      let newStatus: ReleaseRequestRow['status'] = reqRow.status;
      let authorizedAt: string | null = reqRow.authorized_at;
      let releaseSignature: string | null = reqRow.ed25519_release_signature;

      if (reqRow.status === 'pending') {
        if (tally.rejectCount >= TOTAL_TRUSTEE_SLOTS - TRUSTEE_REQUIRED_APPROVALS + 1) {
          newStatus = 'rejected';
          this.db.prepare("UPDATE release_requests SET status = 'rejected' WHERE id = ?").run(reqRow.id);
        } else if (tally.approveCount >= reqRow.required_approvals) {
          newStatus = 'authorized';
          authorizedAt = nowIso;
          releaseSignature = signEd25519Payload(
            {
              releaseRequestId: reqRow.id,
              examId: reqRow.exam_id,
              paperVersionId: reqRow.paper_version_id,
              paperSha256: reqRow.paper_sha256,
              sessionIdentifier: reqRow.session_identifier,
              requiredApprovals: reqRow.required_approvals,
              authorizedAt,
            },
            this.config.ed25519PrivateKeyB64
          );

          this.db
            .prepare(
              `UPDATE release_requests
               SET status = 'authorized', authorized_at = ?, ed25519_release_signature = ?
               WHERE id = ?`
            )
            .run(authorizedAt, releaseSignature, reqRow.id);

          this.db
            .prepare(
              `UPDATE paper_versions
               SET lifecycle_state = 'RELEASE_AUTHORIZED'
               WHERE id = ? AND lifecycle_state NOT IN ('LOCKDOWN', 'UNDER_INVESTIGATION', 'RECOVERY_PENDING', 'SUSPICIOUS')`
            )
            .run(reqRow.paper_version_id);
        }
      }

      this.audit.record({
        actorUserId: params.trusteeUserId,
        actorRole: 'trustee',
        examId: reqRow.exam_id,
        action: `trustee.vote.${params.decision}`,
        result: 'success',
        metadata: {
          voteId,
          releaseRequestId: reqRow.id,
          trusteeSlot: trustee.slot_number,
          approveCount: tally.approveCount,
          rejectCount: tally.rejectCount,
          resultingStatus: newStatus,
        },
      });

      return {
        ok: true as const,
        data: {
          voteId,
          releaseRequestId: reqRow.id,
          decision: params.decision,
          approveCount: tally.approveCount,
          rejectCount: tally.rejectCount,
          requiredApprovals: reqRow.required_approvals,
          remainingApprovalsNeeded: Math.max(0, reqRow.required_approvals - tally.approveCount),
          status: newStatus,
          authorizedAt,
        },
      };
    });

    if (!result.ok) {
      throw Object.assign(new Error(result.message), { statusCode: result.statusCode });
    }
    return result.data;
  }

  computeQuorumTally(releaseRequestId: string, paperVersionId: string, paperSha256: string) {
    const counts = this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN tv.decision = 'approve' THEN 1 ELSE 0 END) as approvals,
           SUM(CASE WHEN tv.decision = 'reject' THEN 1 ELSE 0 END) as rejections
         FROM trustee_votes tv
         JOIN trustees t ON t.id = tv.trustee_id
         JOIN users u ON u.id = t.user_id
         WHERE tv.release_request_id = ?
           AND tv.paper_version_id = ?
           AND tv.paper_sha256 = ?
           AND t.status = 'active'
           AND u.status = 'active'`
      )
      .get(releaseRequestId, paperVersionId, paperSha256) as {
      approvals: number | null;
      rejections: number | null;
    };

    return {
      approveCount: Number(counts.approvals ?? 0),
      rejectCount: Number(counts.rejections ?? 0),
    };
  }

  /**
   * Independent cryptographic & transactional release verification.
   * Never trusts an isolated status column alone—recomputes quorum and verifies Ed25519 signature.
   */
  verifyAuthorizedReleaseForExam(examId: string, now = new Date()): {
    authorized: boolean;
    reason?: string;
    releaseRequest?: ReleaseRequestRow;
    approveCount: number;
  } {
    const nowIso = now.toISOString();
    const latestReq = this.db
      .prepare(
        `SELECT * FROM release_requests
         WHERE exam_id = ? AND status != 'invalidated'
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(examId) as ReleaseRequestRow | undefined;

    if (!latestReq) {
      return { authorized: false, reason: 'No release request exists for this examination.', approveCount: 0 };
    }

    if (latestReq.status !== 'authorized') {
      const tally = this.computeQuorumTally(
        latestReq.id,
        latestReq.paper_version_id,
        latestReq.paper_sha256
      );
      return {
        authorized: false,
        reason: `Release status is '${latestReq.status}' (${tally.approveCount}/${latestReq.required_approvals} approvals).`,
        releaseRequest: latestReq,
        approveCount: tally.approveCount,
      };
    }

    if (latestReq.expires_at <= nowIso) {
      return { authorized: false, reason: 'Release authorization has expired.', releaseRequest: latestReq, approveCount: 0 };
    }

    const currentPaperVer = this.db
      .prepare(
        `SELECT pv.id, pv.plaintext_sha256, pv.lifecycle_state, pv.compromised_at, pv.lockdown_incident_id
         FROM paper_versions pv
         JOIN question_papers qp ON qp.id = pv.paper_id
         WHERE qp.exam_id = ? AND pv.is_current = 1`
      )
      .get(examId) as
      | {
          id: string;
          plaintext_sha256: string;
          lifecycle_state: PaperLifecycleState;
          compromised_at: string | null;
          lockdown_incident_id: string | null;
        }
      | undefined;

    if (!currentPaperVer) {
      return { authorized: false, reason: 'No active question paper version exists.', approveCount: 0 };
    }

    if (currentPaperVer.compromised_at !== null || LOCKED_PAPER_STATES.has(currentPaperVer.lifecycle_state)) {
      return {
        authorized: false,
        reason: `Emergency security hold (${currentPaperVer.lifecycle_state}${
          currentPaperVer.lockdown_incident_id ? `: ${currentPaperVer.lockdown_incident_id}` : ''
        }).`,
        releaseRequest: latestReq,
        approveCount: 0,
      };
    }

    if (
      currentPaperVer.id !== latestReq.paper_version_id ||
      currentPaperVer.plaintext_sha256 !== latestReq.paper_sha256
    ) {
      this.lockdown?.triggerLockdownSync({
        examId,
        paperVersionId: currentPaperVer.id,
        detectionRule: 'integrity.version_substitution',
        reason: 'Release request paper version or SHA-256 mismatch detected during release verification.',
      });
      return {
        authorized: false,
        reason: 'Paper version mismatch detected; release authorization invalidated.',
        approveCount: 0,
      };
    }

    const tally = this.computeQuorumTally(
      latestReq.id,
      latestReq.paper_version_id,
      latestReq.paper_sha256
    );
    if (tally.approveCount < TRUSTEE_REQUIRED_APPROVALS || tally.approveCount < latestReq.required_approvals) {
      return {
        authorized: false,
        reason: 'Insufficient active trustee approvals.',
        releaseRequest: latestReq,
        approveCount: tally.approveCount,
      };
    }

    if (!latestReq.ed25519_release_signature || !latestReq.authorized_at) {
      this.lockdown?.triggerLockdownSync({
        examId,
        paperVersionId: latestReq.paper_version_id,
        detectionRule: 'integrity.signature_invalid',
        reason: 'Authorized release record missing Ed25519 cryptographic signature.',
      });
      return { authorized: false, reason: 'Missing release authorization signature.', approveCount: tally.approveCount };
    }

    const sigValid = verifyEd25519Payload(
      {
        releaseRequestId: latestReq.id,
        examId: latestReq.exam_id,
        paperVersionId: latestReq.paper_version_id,
        paperSha256: latestReq.paper_sha256,
        sessionIdentifier: latestReq.session_identifier,
        requiredApprovals: latestReq.required_approvals,
        authorizedAt: latestReq.authorized_at,
      },
      latestReq.ed25519_release_signature,
      this.config.ed25519PublicKeyB64
    );

    if (!sigValid) {
      this.lockdown?.triggerLockdownSync({
        examId,
        paperVersionId: latestReq.paper_version_id,
        detectionRule: 'integrity.signature_invalid',
        reason: 'Ed25519 release signature verification failed; possible release metadata tampering.',
      });
      return {
        authorized: false,
        reason: 'Ed25519 release signature verification failed.',
        approveCount: tally.approveCount,
      };
    }

    return {
      authorized: true,
      releaseRequest: latestReq,
      approveCount: tally.approveCount,
    };
  }

  listRequestsForTrustee(trusteeUserId: string) {
    const trustee = this.db
      .prepare('SELECT id, slot_number, status FROM trustees WHERE user_id = ?')
      .get(trusteeUserId) as { id: string; slot_number: number; status: string } | undefined;

    if (!trustee) {
      throw Object.assign(new Error('Trustee profile not found.'), { statusCode: 404 });
    }

    const rows = this.db
      .prepare(
        `SELECT rr.*, e.exam_code, e.title as exam_title, e.subject_name,
                e.scheduled_start, e.scheduled_end, pv.version_number,
                tv.decision as my_decision, tv.voted_at as my_voted_at, tv.comment as my_comment
         FROM release_requests rr
         JOIN examinations e ON e.id = rr.exam_id
         JOIN paper_versions pv ON pv.id = rr.paper_version_id
         LEFT JOIN trustee_votes tv ON tv.release_request_id = rr.id AND tv.trustee_id = ?
         ORDER BY rr.created_at DESC`
      )
      .all(trustee.id) as unknown as Array<
      ReleaseRequestRow & {
        exam_code: string;
        exam_title: string;
        subject_name: string;
        scheduled_start: string;
        scheduled_end: string;
        version_number: number;
        my_decision: string | null;
        my_voted_at: string | null;
        my_comment: string | null;
      }
    >;

    const enriched = rows.map((row) => {
      const tally = this.computeQuorumTally(row.id, row.paper_version_id, row.paper_sha256);
      return {
        id: row.id,
        examId: row.exam_id,
        examCode: row.exam_code,
        examTitle: row.exam_title,
        subjectName: row.subject_name,
        scheduledStart: row.scheduled_start,
        scheduledEnd: row.scheduled_end,
        paperVersionId: row.paper_version_id,
        versionNumber: row.version_number,
        paperSha256: row.paper_sha256,
        sessionIdentifier: row.session_identifier,
        status: row.status,
        requiredApprovals: row.required_approvals,
        approveCount: tally.approveCount,
        rejectCount: tally.rejectCount,
        remainingApprovals: Math.max(0, row.required_approvals - tally.approveCount),
        expiresAt: row.expires_at,
        authorizedAt: row.authorized_at,
        myDecision: row.my_decision,
        myVotedAt: row.my_voted_at,
        myComment: row.my_comment,
        integrityVerified: true,
      };
    });

    const history = this.db
      .prepare(
        `SELECT tv.id, tv.release_request_id, tv.decision, tv.comment, tv.voted_at,
                tv.paper_version_id, tv.paper_sha256, e.exam_code, e.title as exam_title, e.subject_name
         FROM trustee_votes tv
         JOIN release_requests rr ON rr.id = tv.release_request_id
         JOIN examinations e ON e.id = rr.exam_id
         WHERE tv.trustee_id = ?
         ORDER BY tv.voted_at DESC`
      )
      .all(trustee.id);

    const recoveryIncidents = this.db
      .prepare(
        `SELECT si.incident_id, si.severity, si.exam_id, si.paper_version_id, si.reason,
                si.containment_status, si.investigation_status, si.investigation_outcome, si.created_at,
                e.exam_code, e.title as exam_title, pv.version_number, pv.lifecycle_state,
                ira.decision as my_recovery_decision,
                (SELECT COUNT(*) FROM incident_recovery_approvals x
                 JOIN trustees t ON t.id = x.trustee_id
                 WHERE x.incident_id = si.incident_id AND x.decision = 'reauthorize' AND t.status = 'active') as reauth_votes,
                (SELECT COUNT(*) FROM incident_recovery_approvals x
                 JOIN trustees t ON t.id = x.trustee_id
                 WHERE x.incident_id = si.incident_id AND x.decision = 'replace_compromised' AND t.status = 'active') as replace_votes
         FROM security_incidents si
         LEFT JOIN examinations e ON e.id = si.exam_id
         LEFT JOIN paper_versions pv ON pv.id = si.paper_version_id
         LEFT JOIN incident_recovery_approvals ira ON ira.incident_id = si.incident_id AND ira.trustee_id = ?
         WHERE si.severity IN ('HIGH', 'CRITICAL') OR si.investigation_status = 'recovery_pending'
         ORDER BY si.created_at DESC LIMIT 20`
      )
      .all(trustee.id);

    return {
      trustee: { id: trustee.id, slotNumber: trustee.slot_number, status: trustee.status },
      requests: enriched,
      history,
      recoveryIncidents,
    };
  }
}
