import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import {
  issueExamAccessToken,
  sha256Hex,
  verifyExamAccessToken,
} from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { PaperService } from '../paper/paperService.js';
import type { LeakDetectionService } from '../security/leakDetectionService.js';
import { LOCKED_PAPER_STATES } from '../security/lockdownService.js';
import type { TrusteeService } from '../trustee/trusteeService.js';

export class StudentService {
  private leakDetection?: LeakDetectionService;

  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly trusteeService: TrusteeService,
    private readonly paperService: PaperService,
    private readonly audit: AuditService
  ) {}

  attachLeakDetection(leakDetection: LeakDetectionService): void {
    this.leakDetection = leakDetection;
  }

  getDashboard(studentUserId: string, centreId: string | null, otpVerified: boolean) {
    if (!centreId) {
      throw Object.assign(new Error('Student has no assigned examination centre.'), { statusCode: 403 });
    }

    const now = new Date();
    this.autoSubmitExpiredDrafts(now);

    const profile = this.db
      .prepare(
        `SELECT u.id, u.full_name, u.phone_e164, u.phone_verified, u.centre_id,
                sp.registration_number, c.code as centre_code, c.name as centre_name, c.location as centre_location
         FROM users u
         JOIN student_profiles sp ON sp.user_id = u.id
         JOIN centres c ON c.id = sp.centre_id
         WHERE u.id = ? AND u.role = 'student' AND sp.centre_id = ?`
      )
      .get(studentUserId, centreId) as
      | {
          id: string;
          full_name: string;
          phone_e164: string;
          phone_verified: number;
          centre_id: string;
          registration_number: string;
          centre_code: string;
          centre_name: string;
          centre_location: string;
        }
      | undefined;

    if (!profile) {
      throw Object.assign(new Error('Student profile not found.'), { statusCode: 404 });
    }

    const assignments = this.db
      .prepare(
        `SELECT sea.exam_id, sea.attendance_status, sea.verified_at,
                e.exam_code, e.title, e.subject_name, e.scheduled_start, e.scheduled_end,
                e.duration_minutes, e.status as exam_status, e.rules_json,
                es.id as submission_id, es.submitted_at, es.submission_mode, es.receipt_sha256,
                ed.started_at as draft_started_at, ed.server_deadline_at as draft_deadline_at,
                ed.last_saved_at as draft_last_saved_at
         FROM student_exam_assignments sea
         JOIN examinations e ON e.id = sea.exam_id
         LEFT JOIN exam_submissions es ON es.student_user_id = sea.student_user_id AND es.exam_id = sea.exam_id
         LEFT JOIN exam_drafts ed ON ed.student_user_id = sea.student_user_id AND ed.exam_id = sea.exam_id
         WHERE sea.student_user_id = ? AND sea.centre_id = ?
         ORDER BY e.scheduled_start ASC`
      )
      .all(studentUserId, centreId) as Array<{
      exam_id: string;
      attendance_status: string;
      verified_at: string | null;
      exam_code: string;
      title: string;
      subject_name: string;
      scheduled_start: string;
      scheduled_end: string;
      duration_minutes: number;
      exam_status: string;
      rules_json: string;
      submission_id: string | null;
      submitted_at: string | null;
      submission_mode: string | null;
      receipt_sha256: string | null;
      draft_started_at: string | null;
      draft_deadline_at: string | null;
      draft_last_saved_at: string | null;
    }>;

    const exams = assignments.map((a) => {
      const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(a.exam_id, now);
      const startMs = Date.parse(a.scheduled_start);
      const endMs = Date.parse(a.scheduled_end);
      const nowMs = now.getTime();
      const withinWindow = nowMs >= startMs && nowMs <= endMs;

      const paperMeta = this.paperService.getCurrentPaperMetadata(a.exam_id);
      const lockdownActive = paperMeta ? LOCKED_PAPER_STATES.has(paperMeta.lifecycle_state) : false;

      return {
        examId: a.exam_id,
        examCode: a.exam_code,
        title: a.title,
        subjectName: a.subject_name,
        scheduledStart: a.scheduled_start,
        scheduledEnd: a.scheduled_end,
        durationMinutes: a.duration_minutes,
        examStatus: a.exam_status,
        attendanceStatus: a.attendance_status,
        rules: JSON.parse(a.rules_json),
        submissionId: a.submission_id,
        submittedAt: a.submitted_at,
        submissionMode: a.submission_mode,
        receiptSha256: a.receipt_sha256,
        hasActiveDraft: Boolean(a.draft_started_at && !a.submitted_at),
        draftStartedAt: a.draft_started_at,
        draftDeadlineAt: a.draft_deadline_at,
        draftLastSavedAt: a.draft_last_saved_at,
        releaseAuthorized: releaseCheck.authorized && !lockdownActive,
        releaseReason: lockdownActive
          ? `EMERGENCY HOLD (${paperMeta?.lifecycle_state})`
          : releaseCheck.authorized
            ? 'Authorized (3-of-5 quorum verified)'
            : releaseCheck.reason,
        approvalsCount: releaseCheck.approveCount,
        paperLifecycleState: paperMeta?.lifecycle_state ?? 'DRAFT',
        lockdownActive,
        withinExamWindow: withinWindow,
        canStartExam:
          otpVerified &&
          releaseCheck.authorized &&
          !lockdownActive &&
          withinWindow &&
          !a.submitted_at &&
          a.exam_status !== 'closed',
      };
    });

    const history = this.getSubmissionHistory(studentUserId);

    return {
      student: {
        userId: profile.id,
        fullName: profile.full_name,
        registrationNumber: profile.registration_number,
        phoneVerified: profile.phone_verified === 1,
        otpVerified,
        centre: {
          id: profile.centre_id,
          code: profile.centre_code,
          name: profile.centre_name,
          location: profile.centre_location,
        },
      },
      exams,
      history,
    };
  }

  async issueExamAccessToken(params: {
    studentUserId: string;
    sessionId: string;
    centreId: string | null;
    otpVerified: boolean;
    examId: string;
    ipAddress?: string;
    now?: Date;
  }) {
    const now = params.now ?? new Date();
    const nowIso = now.toISOString();

    if (!params.otpVerified) {
      throw Object.assign(new Error('Mobile OTP verification required before starting examination.'), {
        statusCode: 403,
      });
    }
    if (!params.centreId) {
      throw Object.assign(new Error('Student centre binding missing.'), { statusCode: 403 });
    }

    const assignment = this.db
      .prepare(
        `SELECT sea.centre_id, sp.registration_number,
                e.scheduled_start, e.scheduled_end, e.status as exam_status
         FROM student_exam_assignments sea
         JOIN student_profiles sp ON sp.user_id = sea.student_user_id
         JOIN examinations e ON e.id = sea.exam_id
         WHERE sea.student_user_id = ? AND sea.exam_id = ?`
      )
      .get(params.studentUserId, params.examId) as
      | {
          centre_id: string;
          registration_number: string;
          scheduled_start: string;
          scheduled_end: string;
          exam_status: string;
        }
      | undefined;

    if (!assignment) {
      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.token_issue',
        result: 'denied',
        metadata: { reason: 'student_not_assigned_to_exam' },
      });
      await this.leakDetection?.evaluateSignal({
        type: 'paper.unauthorized_access',
        examId: params.examId,
        actorUserId: params.studentUserId,
        actorRole: 'student',
        sessionId: params.sessionId,
        ipAddress: params.ipAddress,
        details: 'Student requested exam token for an unassigned examination.',
      });
      throw Object.assign(new Error('Forbidden: you are not assigned to this examination.'), { statusCode: 403 });
    }

    if (assignment.centre_id !== params.centreId) {
      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'centre_isolation.denied',
        result: 'denied',
        metadata: { expectedCentreId: assignment.centre_id, sessionCentreId: params.centreId },
      });
      await this.leakDetection?.evaluateSignal({
        type: 'centre.cross_access_attempt',
        examId: params.examId,
        actorUserId: params.studentUserId,
        actorRole: 'student',
        sessionId: params.sessionId,
        ipAddress: params.ipAddress,
        details: `Student centre mismatch (${params.centreId} vs ${assignment.centre_id}).`,
      });
      throw Object.assign(new Error('Forbidden: examination centre mismatch.'), { statusCode: 403 });
    }

    if (assignment.exam_status === 'closed' || nowIso < assignment.scheduled_start || nowIso > assignment.scheduled_end) {
      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.token_issue',
        result: 'denied',
        metadata: { reason: 'outside_permitted_exam_window', nowIso },
      });
      await this.leakDetection?.evaluateSignal({
        type: 'exam.outside_window_attempt',
        examId: params.examId,
        actorUserId: params.studentUserId,
        actorRole: 'student',
        sessionId: params.sessionId,
        ipAddress: params.ipAddress,
        details: 'Student attempted to obtain exam token outside authorized examination window.',
      });
      throw Object.assign(new Error('Examination is not currently within its permitted schedule window.'), {
        statusCode: 403,
      });
    }

    const integrity = this.paperService.verifyPaperIntegrity(params.examId);
    if (!integrity.valid) {
      throw Object.assign(
        new Error(`Emergency security hold: ${integrity.reason ?? 'paper integrity failed'}`),
        { statusCode: 423 }
      );
    }

    const existingSub = this.db
      .prepare('SELECT id FROM exam_submissions WHERE student_user_id = ? AND exam_id = ?')
      .get(params.studentUserId, params.examId);
    if (existingSub) {
      throw Object.assign(new Error('Examination already submitted.'), { statusCode: 409 });
    }

    const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(params.examId, now);
    if (!releaseCheck.authorized || !releaseCheck.releaseRequest) {
      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.token_issue',
        result: 'denied',
        metadata: { reason: releaseCheck.reason },
      });
      throw Object.assign(
        new Error(`Question paper release is not authorized: ${releaseCheck.reason}`),
        { statusCode: 403 }
      );
    }

    const jti = crypto.randomUUID();
    const iat = Math.floor(now.getTime() / 1000);
    const exp = iat + 300; // Short-lived 5-minute single-use access token
    const expiresAtIso = new Date(exp * 1000).toISOString();
    const watermarkTag = sha256Hex(
      `${assignment.registration_number}:${params.centreId}:${params.examId}:${params.sessionId}:${jti}`
    ).slice(0, 16).toUpperCase();

    const signedToken = issueExamAccessToken(
      {
        jti,
        sub: params.studentUserId,
        examId: params.examId,
        centreId: params.centreId,
        paperVersionId: releaseCheck.releaseRequest.paper_version_id,
        sessionId: params.sessionId,
        watermarkTag,
        iat,
        exp,
      },
      this.config.ed25519PrivateKeyB64
    );

    this.db
      .prepare(
        `INSERT INTO exam_access_tokens (
          jti, student_user_id, exam_id, centre_id, paper_version_id, session_id,
          issued_at, expires_at, use_count, max_uses, revoked_at, watermark_tag
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1, NULL, ?)`
      )
      .run(
        jti,
        params.studentUserId,
        params.examId,
        params.centreId,
        releaseCheck.releaseRequest.paper_version_id,
        params.sessionId,
        nowIso,
        expiresAtIso,
        watermarkTag
      );

    this.audit.record({
      actorUserId: params.studentUserId,
      actorRole: 'student',
      examId: params.examId,
      centreId: params.centreId,
      action: 'exam.token_issued',
      result: 'success',
      metadata: { jti, paperVersionId: releaseCheck.releaseRequest.paper_version_id, watermarkTag, expiresAtIso },
    });

    return {
      accessToken: signedToken,
      jti,
      expiresAt: expiresAtIso,
      watermarkTag,
    };
  }

  async accessQuestionPaper(params: {
    studentUserId: string;
    sessionId: string;
    centreId: string | null;
    otpVerified: boolean;
    examId: string;
    accessToken: string;
    ipAddress?: string;
    now?: Date;
  }) {
    const now = params.now ?? new Date();
    const nowIso = now.toISOString();

    if (!params.otpVerified || !params.centreId) {
      throw Object.assign(new Error('OTP-verified student session required.'), { statusCode: 403 });
    }

    let claims;
    try {
      claims = verifyExamAccessToken(
        params.accessToken,
        this.config.ed25519PublicKeyB64,
        Math.floor(now.getTime() / 1000)
      );
    } catch (err) {
      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.paper_access',
        result: 'denied',
        metadata: { reason: (err as Error).message },
      });
      await this.leakDetection?.evaluateSignal({
        type: 'paper.unauthorized_access',
        examId: params.examId,
        actorUserId: params.studentUserId,
        actorRole: 'student',
        sessionId: params.sessionId,
        ipAddress: params.ipAddress,
        details: `Invalid exam access token presented: ${(err as Error).message}`,
      });
      throw Object.assign(new Error((err as Error).message), { statusCode: 401 });
    }

    if (
      claims.sub !== params.studentUserId ||
      claims.examId !== params.examId ||
      claims.centreId !== params.centreId ||
      claims.sessionId !== params.sessionId
    ) {
      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.suspicious_token_binding_mismatch',
        result: 'denied',
        metadata: { jti: claims.jti, tokenSub: claims.sub, tokenExam: claims.examId, tokenCentre: claims.centreId },
      });
      await this.leakDetection?.evaluateSignal({
        type: 'token.binding_mismatch',
        examId: params.examId,
        paperVersionId: claims.paperVersionId,
        actorUserId: params.studentUserId,
        actorRole: 'student',
        sessionId: params.sessionId,
        ipAddress: params.ipAddress,
        details: 'Exam access token session/student/centre binding mismatch.',
      });
      throw Object.assign(new Error('Token binding mismatch: access denied.'), { statusCode: 403 });
    }

    const txResult = runInTransaction(this.db, () => {
      const tokenRow = this.db
        .prepare('SELECT * FROM exam_access_tokens WHERE jti = ?')
        .get(claims.jti) as
        | {
            jti: string;
            student_user_id: string;
            exam_id: string;
            centre_id: string;
            paper_version_id: string;
            session_id: string;
            expires_at: string;
            use_count: number;
            max_uses: number;
            revoked_at: string | null;
          }
        | undefined;

      if (!tokenRow || tokenRow.revoked_at !== null) {
        this.audit.record({
          actorUserId: params.studentUserId,
          actorRole: 'student',
          examId: params.examId,
          centreId: params.centreId,
          action: 'exam.revoked_token_attempt',
          result: 'denied',
          metadata: { jti: claims.jti },
        });
        return {
          ok: false as const,
          statusCode: 401,
          signal: 'token.revoked_attempt' as const,
          message: 'Exam access token is revoked or unknown.',
        };
      }

      if (tokenRow.expires_at <= nowIso) {
        return { ok: false as const, statusCode: 401, signal: null, message: 'Exam access token expired.' };
      }

      if (tokenRow.use_count >= tokenRow.max_uses) {
        this.audit.record({
          actorUserId: params.studentUserId,
          actorRole: 'student',
          examId: params.examId,
          centreId: params.centreId,
          action: 'exam.token_replay_attempt',
          result: 'denied',
          metadata: { jti: claims.jti },
        });
        return {
          ok: false as const,
          statusCode: 401,
          signal: 'token.replay_attempt' as const,
          message: 'Exam access token replay blocked (single-use exhausted).',
        };
      }

      const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(params.examId, now);
      if (
        !releaseCheck.authorized ||
        !releaseCheck.releaseRequest ||
        releaseCheck.releaseRequest.paper_version_id !== claims.paperVersionId
      ) {
        return {
          ok: false as const,
          statusCode: 403,
          signal: null,
          message: releaseCheck.reason ?? 'Paper release authorization is invalid or superseded.',
        };
      }

      const assignment = this.db
        .prepare(
          `SELECT sp.registration_number, e.scheduled_start, e.scheduled_end, e.status
           FROM student_exam_assignments sea
           JOIN student_profiles sp ON sp.user_id = sea.student_user_id
           JOIN examinations e ON e.id = sea.exam_id
           WHERE sea.student_user_id = ? AND sea.exam_id = ? AND sea.centre_id = ?`
        )
        .get(params.studentUserId, params.examId, params.centreId) as
        | { registration_number: string; scheduled_start: string; scheduled_end: string; status: string }
        | undefined;

      if (!assignment || assignment.status === 'closed' || nowIso < assignment.scheduled_start || nowIso > assignment.scheduled_end) {
        return {
          ok: false as const,
          statusCode: 403,
          signal: 'exam.outside_window_attempt' as const,
          message: 'Outside permitted examination session window.',
        };
      }

      // Single-use token consumption
      this.db
        .prepare('UPDATE exam_access_tokens SET use_count = use_count + 1 WHERE jti = ?')
        .run(claims.jti);

      return { ok: true as const, registrationNumber: assignment.registration_number };
    });

    if (!txResult.ok) {
      if (txResult.signal) {
        await this.leakDetection?.evaluateSignal({
          type: txResult.signal,
          examId: params.examId,
          paperVersionId: claims.paperVersionId,
          actorUserId: params.studentUserId,
          actorRole: 'student',
          sessionId: params.sessionId,
          ipAddress: params.ipAddress,
          details: txResult.message,
        });
      }
      throw Object.assign(new Error(txResult.message), { statusCode: txResult.statusCode });
    }
    const registrationNumber = txResult.registrationNumber;

    const paperResponse = this.paperService.decryptForAuthorizedStudent({
      examId: params.examId,
      paperVersionId: claims.paperVersionId,
      registrationNumber,
      centreId: params.centreId,
      watermarkTag: claims.watermarkTag,
    });

    const examMeta = this.db
      .prepare('SELECT scheduled_end, duration_minutes FROM examinations WHERE id = ?')
      .get(params.examId) as { scheduled_end: string; duration_minutes: number };

    const sessionState = runInTransaction(this.db, () => {
      const existingDraft = this.db
        .prepare(
          `SELECT started_at, server_deadline_at, answers_json, marked_for_review_json,
                  current_question_index, last_saved_at
           FROM exam_drafts
           WHERE student_user_id = ? AND exam_id = ?`
        )
        .get(params.studentUserId, params.examId) as
        | {
            started_at: string;
            server_deadline_at: string;
            answers_json: string;
            marked_for_review_json: string;
            current_question_index: number;
            last_saved_at: string;
          }
        | undefined;

      if (existingDraft) {
        if (nowIso > existingDraft.server_deadline_at) {
          return { expired: true as const, draft: existingDraft };
        }
        return {
          expired: false as const,
          startedAt: existingDraft.started_at,
          serverDeadlineAt: existingDraft.server_deadline_at,
          serverNow: nowIso,
          answers: JSON.parse(existingDraft.answers_json) as Record<string, string>,
          markedForReview: JSON.parse(existingDraft.marked_for_review_json) as string[],
          currentQuestionIndex: existingDraft.current_question_index,
          lastSavedAt: existingDraft.last_saved_at,
        };
      }

      const durationDeadline = new Date(now.getTime() + examMeta.duration_minutes * 60_000).toISOString();
      const serverDeadlineAt = durationDeadline < examMeta.scheduled_end ? durationDeadline : examMeta.scheduled_end;

      this.db
        .prepare(
          `INSERT INTO exam_drafts (
            id, student_user_id, exam_id, centre_id, paper_version_id,
            started_at, server_deadline_at, answers_json, marked_for_review_json,
            current_question_index, last_saved_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', '[]', 0, ?)`
        )
        .run(
          crypto.randomUUID(),
          params.studentUserId,
          params.examId,
          params.centreId!,
          claims.paperVersionId,
          nowIso,
          serverDeadlineAt,
          nowIso
        );

      return {
        expired: false as const,
        startedAt: nowIso,
        serverDeadlineAt,
        serverNow: nowIso,
        answers: {} as Record<string, string>,
        markedForReview: [] as string[],
        currentQuestionIndex: 0,
        lastSavedAt: nowIso,
      };
    });

    if (sessionState.expired) {
      this.autoSubmitExpiredDrafts(now);
      throw Object.assign(
        new Error('Examination timer has expired; previously saved answers have been finalized.'),
        { statusCode: 403 }
      );
    }

    this.audit.record({
      actorUserId: params.studentUserId,
      actorRole: 'student',
      examId: params.examId,
      centreId: params.centreId,
      action: 'exam.paper_accessed',
      result: 'success',
      metadata: {
        jti: claims.jti,
        paperVersionId: claims.paperVersionId,
        watermarkTag: claims.watermarkTag,
      },
    });

    return {
      ...paperResponse,
      sessionState,
    };
  }

  revokeAccessToken(jti: string, actorUserId: string, actorRole: string) {
    const nowIso = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE exam_access_tokens SET revoked_at = ? WHERE jti = ? AND revoked_at IS NULL')
      .run(nowIso, jti);
    this.audit.record({
      actorUserId,
      actorRole,
      action: 'exam.token_revoked',
      result: res.changes > 0 ? 'success' : 'failure',
      metadata: { jti },
    });
    return { revoked: res.changes > 0 };
  }

  saveDraft(params: {
    studentUserId: string;
    centreId: string | null;
    otpVerified: boolean;
    examId: string;
    answers: Record<string, string>;
    markedForReview?: string[];
    currentQuestionIndex?: number;
    now?: Date;
  }) {
    const now = params.now ?? new Date();
    const nowIso = now.toISOString();
    if (!params.otpVerified || !params.centreId) {
      throw Object.assign(new Error('Verified student session required.'), { statusCode: 403 });
    }

    const txOutcome = runInTransaction(this.db, () => {
      const assignment = this.db
        .prepare(
          `SELECT sea.id, e.scheduled_start, e.scheduled_end, e.status
           FROM student_exam_assignments sea
           JOIN examinations e ON e.id = sea.exam_id
           WHERE sea.student_user_id = ? AND sea.exam_id = ? AND sea.centre_id = ?`
        )
        .get(params.studentUserId, params.examId, params.centreId) as
        | { id: string; scheduled_start: string; scheduled_end: string; status: string }
        | undefined;

      if (!assignment) {
        return { ok: false as const, statusCode: 403, message: 'Forbidden: not assigned to this examination.' };
      }

      const existingSub = this.db
        .prepare('SELECT id FROM exam_submissions WHERE student_user_id = ? AND exam_id = ?')
        .get(params.studentUserId, params.examId);
      if (existingSub) {
        return { ok: false as const, statusCode: 409, message: 'Examination already submitted and immutable.' };
      }

      const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(params.examId, now);
      if (!releaseCheck.authorized) {
        return { ok: false as const, statusCode: 423, message: releaseCheck.reason ?? 'Paper access locked.' };
      }

      const draft = this.db
        .prepare(
          `SELECT id, started_at, server_deadline_at, answers_json
           FROM exam_drafts
           WHERE student_user_id = ? AND exam_id = ?`
        )
        .get(params.studentUserId, params.examId) as
        | { id: string; started_at: string; server_deadline_at: string; answers_json: string }
        | undefined;

      if (!draft) {
        return {
          ok: false as const,
          statusCode: 403,
          message: 'Active examination session not found. Start the examination first.',
        };
      }

      const effectiveDeadline =
        draft.server_deadline_at < assignment.scheduled_end ? draft.server_deadline_at : assignment.scheduled_end;

      if (assignment.status === 'closed' || nowIso > effectiveDeadline) {
        // Strictly reject new answers after server deadline; finalize ONLY previously saved draft answers
        const priorSubmission = this.finalizeSingleDraft(
          params.studentUserId,
          params.examId,
          params.centreId!,
          draft.answers_json,
          effectiveDeadline
        );
        return {
          ok: false as const,
          statusCode: 403,
          expired: true,
          autoSubmitted: true,
          submissionId: priorSubmission.submissionId,
          submittedAt: priorSubmission.submittedAt,
          message: 'Server-authoritative examination deadline expired; late answers rejected and prior draft finalized.',
        };
      }

      const marked = JSON.stringify((params.markedForReview ?? []).slice(0, 200));
      const idx = Math.max(0, Math.min(500, Math.floor(params.currentQuestionIndex ?? 0)));

      this.db
        .prepare(
          `UPDATE exam_drafts
           SET answers_json = ?, marked_for_review_json = ?, current_question_index = ?, last_saved_at = ?
           WHERE id = ?`
        )
        .run(JSON.stringify(params.answers), marked, idx, nowIso, draft.id);

      return {
        ok: true as const,
        saved: true,
        lastSavedAt: nowIso,
        startedAt: draft.started_at,
        serverDeadlineAt: effectiveDeadline,
        serverNow: nowIso,
      };
    });

    if (!txOutcome.ok) {
      throw Object.assign(new Error(txOutcome.message), {
        statusCode: txOutcome.statusCode,
        expired: 'expired' in txOutcome ? txOutcome.expired : undefined,
        submissionId: 'submissionId' in txOutcome ? txOutcome.submissionId : undefined,
      });
    }

    return txOutcome;
  }

  private finalizeSingleDraft(
    studentUserId: string,
    examId: string,
    centreId: string,
    answersJson: string,
    submittedAtIso: string
  ) {
    const existing = this.db
      .prepare('SELECT id, submitted_at FROM exam_submissions WHERE student_user_id = ? AND exam_id = ?')
      .get(studentUserId, examId) as { id: string; submitted_at: string } | undefined;
    if (existing) {
      return { submissionId: existing.id, submittedAt: existing.submitted_at };
    }

    const submissionId = crypto.randomUUID();
    const receiptSha256 = sha256Hex(
      JSON.stringify({ submissionId, studentUserId, examId, centreId, answersJson, submittedAt: submittedAtIso, mode: 'auto_expired' })
    );

    this.db
      .prepare(
        `INSERT INTO exam_submissions (
          id, student_user_id, exam_id, centre_id, answers_json, submission_mode, receipt_sha256, submitted_at
        ) VALUES (?, ?, ?, ?, ?, 'auto_expired', ?, ?)`
      )
      .run(submissionId, studentUserId, examId, centreId, answersJson, receiptSha256, submittedAtIso);

    this.db
      .prepare('DELETE FROM exam_drafts WHERE student_user_id = ? AND exam_id = ?')
      .run(studentUserId, examId);

    this.db
      .prepare(
        `UPDATE exam_access_tokens SET revoked_at = ?
         WHERE student_user_id = ? AND exam_id = ? AND revoked_at IS NULL`
      )
      .run(submittedAtIso, studentUserId, examId);

    this.audit.record({
      actorUserId: studentUserId,
      actorRole: 'student',
      examId,
      centreId,
      action: 'exam.auto_submitted',
      result: 'success',
      metadata: { submissionId, receiptSha256 },
    });

    return { submissionId, submittedAt: submittedAtIso };
  }

  autoSubmitExpiredDrafts(now = new Date()): number {
    const nowIso = now.toISOString();
    const expiredDrafts = this.db
      .prepare(
        `SELECT ed.student_user_id, ed.exam_id, ed.centre_id, ed.answers_json,
                CASE WHEN ed.server_deadline_at < e.scheduled_end THEN ed.server_deadline_at ELSE e.scheduled_end END as effective_deadline
         FROM exam_drafts ed
         JOIN examinations e ON e.id = ed.exam_id
         LEFT JOIN exam_submissions es ON es.student_user_id = ed.student_user_id AND es.exam_id = ed.exam_id
         WHERE es.id IS NULL AND (ed.server_deadline_at <= ? OR e.scheduled_end <= ? OR e.status = 'closed')`
      )
      .all(nowIso, nowIso) as Array<{
      student_user_id: string;
      exam_id: string;
      centre_id: string;
      answers_json: string;
      effective_deadline: string;
    }>;

    if (expiredDrafts.length === 0) return 0;

    let count = 0;
    runInTransaction(this.db, () => {
      for (const d of expiredDrafts) {
        const submitStamp = d.effective_deadline <= nowIso ? d.effective_deadline : nowIso;
        this.finalizeSingleDraft(d.student_user_id, d.exam_id, d.centre_id, d.answers_json, submitStamp);
        count++;
      }
    });
    return count;
  }

  getSubmissionHistory(studentUserId: string) {
    const rows = this.db
      .prepare(
        `SELECT es.id as submission_id, es.exam_id, es.centre_id, es.answers_json,
                es.submission_mode, es.receipt_sha256, es.submitted_at,
                e.exam_code, e.title, e.subject_name, c.code as centre_code, c.name as centre_name
         FROM exam_submissions es
         JOIN examinations e ON e.id = es.exam_id
         JOIN centres c ON c.id = es.centre_id
         WHERE es.student_user_id = ?
         ORDER BY es.submitted_at DESC`
      )
      .all(studentUserId) as Array<{
      submission_id: string;
      exam_id: string;
      centre_id: string;
      answers_json: string;
      submission_mode: string;
      receipt_sha256: string;
      submitted_at: string;
      exam_code: string;
      title: string;
      subject_name: string;
      centre_code: string;
      centre_name: string;
    }>;

    return rows.map((r) => {
      let answeredCount = 0;
      try {
        const parsed = JSON.parse(r.answers_json) as Record<string, string>;
        answeredCount = Object.values(parsed).filter((v) => typeof v === 'string' && v.trim().length > 0).length;
      } catch {
        answeredCount = 0;
      }
      return {
        submissionId: r.submission_id,
        examId: r.exam_id,
        examCode: r.exam_code,
        title: r.title,
        subjectName: r.subject_name,
        centreCode: r.centre_code,
        centreName: r.centre_name,
        submissionMode: r.submission_mode || 'manual',
        receiptSha256: r.receipt_sha256,
        answeredCount,
        submittedAt: r.submitted_at,
      };
    });
  }

  submitExamination(params: {
    studentUserId: string;
    centreId: string | null;
    otpVerified: boolean;
    examId: string;
    answers: Record<string, string>;
    now?: Date;
  }) {
    const now = params.now ?? new Date();
    const nowIso = now.toISOString();
    if (!params.otpVerified || !params.centreId) {
      throw Object.assign(new Error('Verified student session required.'), { statusCode: 403 });
    }

    return runInTransaction(this.db, () => {
      const assignment = this.db
        .prepare(
          `SELECT sea.id, e.scheduled_start, e.scheduled_end, e.status
           FROM student_exam_assignments sea
           JOIN examinations e ON e.id = sea.exam_id
           WHERE sea.student_user_id = ? AND sea.exam_id = ? AND sea.centre_id = ?`
        )
        .get(params.studentUserId, params.examId, params.centreId) as
        | { id: string; scheduled_start: string; scheduled_end: string; status: string }
        | undefined;

      if (!assignment) {
        throw Object.assign(new Error('Forbidden: not assigned to this examination at your centre.'), {
          statusCode: 403,
        });
      }

      const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(params.examId, now);
      if (!releaseCheck.authorized) {
        throw Object.assign(new Error('Cannot submit: examination has not been released.'), { statusCode: 403 });
      }

      const draft = this.db
        .prepare('SELECT server_deadline_at FROM exam_drafts WHERE student_user_id = ? AND exam_id = ?')
        .get(params.studentUserId, params.examId) as { server_deadline_at: string } | undefined;

      const effectiveDeadline =
        draft && draft.server_deadline_at < assignment.scheduled_end
          ? draft.server_deadline_at
          : assignment.scheduled_end;

      if (assignment.status === 'closed' || nowIso > effectiveDeadline) {
        throw Object.assign(new Error('Examination submission window has closed.'), { statusCode: 403 });
      }

      const existing = this.db
        .prepare('SELECT id FROM exam_submissions WHERE student_user_id = ? AND exam_id = ?')
        .get(params.studentUserId, params.examId);
      if (existing) {
        throw Object.assign(new Error('Examination already submitted.'), { statusCode: 409 });
      }

      const submissionId = crypto.randomUUID();
      const answersJson = JSON.stringify(params.answers);
      const receiptSha256 = sha256Hex(
        JSON.stringify({
          submissionId,
          studentUserId: params.studentUserId,
          examId: params.examId,
          centreId: params.centreId,
          answersJson,
          submittedAt: nowIso,
          mode: 'manual',
        })
      );

      this.db
        .prepare(
          `INSERT INTO exam_submissions (
            id, student_user_id, exam_id, centre_id, answers_json, submission_mode, receipt_sha256, submitted_at
          ) VALUES (?, ?, ?, ?, ?, 'manual', ?, ?)`
        )
        .run(submissionId, params.studentUserId, params.examId, params.centreId, answersJson, receiptSha256, nowIso);

      this.db
        .prepare('DELETE FROM exam_drafts WHERE student_user_id = ? AND exam_id = ?')
        .run(params.studentUserId, params.examId);

      // Revoke any active access tokens after submission
      this.db
        .prepare(
          `UPDATE exam_access_tokens SET revoked_at = ?
           WHERE student_user_id = ? AND exam_id = ? AND revoked_at IS NULL`
        )
        .run(nowIso, params.studentUserId, params.examId);

      const answeredCount = Object.values(params.answers).filter((v) => typeof v === 'string' && v.trim().length > 0).length;

      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.submitted',
        result: 'success',
        metadata: { submissionId, receiptSha256, answeredCount },
      });

      return {
        submissionId,
        submittedAt: nowIso,
        submissionMode: 'manual' as const,
        answeredCount,
        receiptSha256,
      };
    });
  }
}
