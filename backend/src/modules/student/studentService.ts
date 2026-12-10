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
                es.submitted_at
         FROM student_exam_assignments sea
         JOIN examinations e ON e.id = sea.exam_id
         LEFT JOIN exam_submissions es ON es.student_user_id = sea.student_user_id AND es.exam_id = sea.exam_id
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
      submitted_at: string | null;
    }>;

    const now = new Date();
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
        submittedAt: a.submitted_at,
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

    return paperResponse;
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

  submitExamination(params: {
    studentUserId: string;
    centreId: string | null;
    otpVerified: boolean;
    examId: string;
    answers: Record<string, string>;
    now?: Date;
  }) {
    const nowIso = (params.now ?? new Date()).toISOString();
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

      const releaseCheck = this.trusteeService.verifyAuthorizedReleaseForExam(params.examId, params.now ?? new Date());
      if (!releaseCheck.authorized) {
        throw Object.assign(new Error('Cannot submit: examination has not been released.'), { statusCode: 403 });
      }

      if (assignment.status === 'closed' || nowIso > assignment.scheduled_end) {
        throw Object.assign(new Error('Examination submission window has closed.'), { statusCode: 403 });
      }

      const existing = this.db
        .prepare('SELECT id FROM exam_submissions WHERE student_user_id = ? AND exam_id = ?')
        .get(params.studentUserId, params.examId);
      if (existing) {
        throw Object.assign(new Error('Examination already submitted.'), { statusCode: 409 });
      }

      const submissionId = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO exam_submissions (id, student_user_id, exam_id, centre_id, answers_json, submitted_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(submissionId, params.studentUserId, params.examId, params.centreId, JSON.stringify(params.answers), nowIso);

      // Revoke any active access tokens after submission
      this.db
        .prepare(
          `UPDATE exam_access_tokens SET revoked_at = ?
           WHERE student_user_id = ? AND exam_id = ? AND revoked_at IS NULL`
        )
        .run(nowIso, params.studentUserId, params.examId);

      this.audit.record({
        actorUserId: params.studentUserId,
        actorRole: 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'exam.submitted',
        result: 'success',
        metadata: { submissionId },
      });

      return { submissionId, submittedAt: nowIso };
    });
  }
}
