import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import { hashPassword } from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { AuthService } from '../auth/authService.js';
import type { OtpPolicy, OtpService } from '../otp/otpService.js';
import { normalizePhoneE164, type ISmsProvider } from '../otp/smsProvider.js';

export class AdminService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly authService: AuthService,
    private readonly otpService: OtpService,
    private readonly smsProvider: ISmsProvider,
    private readonly audit: AuditService
  ) {}

  getDashboardOverview() {
    const totalStudents = (
      this.db.prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'student'").get() as { cnt: number }
    ).cnt;
    const activeExams = (
      this.db
        .prepare("SELECT COUNT(*) as cnt FROM examinations WHERE status IN ('scheduled', 'active')")
        .get() as { cnt: number }
    ).cnt;
    const totalCentres = (
      this.db.prepare('SELECT COUNT(*) as cnt FROM centres').get() as { cnt: number }
    ).cnt;

    const trustees = this.db
      .prepare(
        `SELECT t.id, t.user_id, t.slot_number, t.status as trustee_status, u.username, u.full_name, u.status as user_status, u.mfa_enabled, u.password_setup_required
         FROM trustees t
         JOIN users u ON u.id = t.user_id
         ORDER BY t.slot_number ASC`
      )
      .all();

    const releaseRequests = this.db
      .prepare(
        `SELECT rr.id, rr.exam_id, rr.paper_version_id, rr.paper_sha256, rr.session_identifier,
                rr.required_approvals, rr.status, rr.expires_at, rr.authorized_at, rr.created_at,
                e.exam_code, e.title as exam_title, e.subject_name,
                (SELECT COUNT(*) FROM trustee_votes tv
                 JOIN trustees t ON t.id = tv.trustee_id
                 WHERE tv.release_request_id = rr.id AND tv.decision = 'approve' AND t.status = 'active') as approve_count
         FROM release_requests rr
         JOIN examinations e ON e.id = rr.exam_id
         ORDER BY rr.created_at DESC LIMIT 30`
      )
      .all();

    const securityAlerts = this.db
      .prepare(
        `SELECT event_id, timestamp, actor_user_id, actor_role, exam_id, centre_id, action, result, metadata_json
         FROM audit_logs
         WHERE result IN ('denied', 'failure')
         ORDER BY id DESC LIMIT 40`
      )
      .all();

    const suspiciousReports = this.db
      .prepare(
        `SELECT sr.*, c.code as centre_code, e.exam_code
         FROM suspicious_reports sr
         JOIN centres c ON c.id = sr.centre_id
         JOIN examinations e ON e.id = sr.exam_id
         ORDER BY sr.created_at DESC LIMIT 20`
      )
      .all();

    const centres = this.db.prepare('SELECT * FROM centres ORDER BY code ASC').all();
    const exams = this.db
      .prepare(
        `SELECT e.*,
                (SELECT pv.version_number FROM paper_versions pv
                 JOIN question_papers qp ON qp.id = pv.paper_id
                 WHERE qp.exam_id = e.id AND pv.is_current = 1) as current_paper_version,
                (SELECT pv.lifecycle_state FROM paper_versions pv
                 JOIN question_papers qp ON qp.id = pv.paper_id
                 WHERE qp.exam_id = e.id AND pv.is_current = 1) as paper_lifecycle_state,
                (SELECT pv.lockdown_incident_id FROM paper_versions pv
                 JOIN question_papers qp ON qp.id = pv.paper_id
                 WHERE qp.exam_id = e.id AND pv.is_current = 1) as lockdown_incident_id
         FROM examinations e
         ORDER BY e.scheduled_start ASC`
      )
      .all();

    const conductors = this.db
      .prepare(
        `SELECT u.id, u.username, u.full_name, u.phone_e164, u.centre_id, u.status, u.password_setup_required, c.code as centre_code, c.name as centre_name
         FROM users u
         LEFT JOIN centres c ON c.id = u.centre_id
         WHERE u.role = 'conductor'
         ORDER BY u.full_name ASC`
      )
      .all();

    const students = this.db
      .prepare(
        `SELECT u.id, u.full_name, u.phone_e164, u.status, sp.registration_number, sp.centre_id, c.code as centre_code
         FROM users u
         JOIN student_profiles sp ON sp.user_id = u.id
         JOIN centres c ON c.id = sp.centre_id
         ORDER BY sp.registration_number ASC`
      )
      .all();

    const auditVerification = this.audit.verifyChain();
    const otpPolicy = this.otpService.getPolicy();

    return {
      stats: {
        totalStudents,
        activeExams,
        totalCentres,
        activeTrustees: trustees.filter((t) => (t as { trustee_status: string }).trustee_status === 'active').length,
      },
      systemHealth: {
        status: auditVerification.valid ? 'healthy' : 'audit_integrity_warning',
        environment: this.config.nodeEnv,
        smsProvider: this.smsProvider.name,
        smsConfigured: this.smsProvider.isConfigured(),
        auditChainValid: auditVerification.valid,
        auditTotalRecords: auditVerification.totalRecords,
        timestamp: new Date().toISOString(),
      },
      otpPolicy,
      centres,
      exams,
      conductors,
      students,
      trustees,
      releaseRequests,
      securityAlerts,
      suspiciousReports,
    };
  }

  createCentre(params: { code: string; name: string; location: string; actorUserId: string }) {
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    this.db
      .prepare('INSERT INTO centres (id, code, name, location, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, params.code.trim(), params.name.trim(), params.location.trim(), nowIso);

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: 'admin',
      centreId: id,
      action: 'admin.centre_created',
      result: 'success',
      metadata: { code: params.code.trim(), name: params.name.trim() },
    });

    return { id, code: params.code.trim(), name: params.name.trim(), location: params.location.trim() };
  }

  createExamination(params: {
    examCode: string;
    title: string;
    subjectName: string;
    scheduledStart: string;
    scheduledEnd: string;
    durationMinutes: number;
    rules: Record<string, unknown>;
    actorUserId: string;
  }) {
    if (Date.parse(params.scheduledEnd) <= Date.parse(params.scheduledStart)) {
      throw Object.assign(new Error('Scheduled end must be after scheduled start.'), { statusCode: 400 });
    }
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO examinations (
          id, exam_code, title, subject_name, scheduled_start, scheduled_end,
          duration_minutes, status, rules_json, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, ?, ?)`
      )
      .run(
        id,
        params.examCode.trim(),
        params.title.trim(),
        params.subjectName.trim(),
        params.scheduledStart,
        params.scheduledEnd,
        params.durationMinutes,
        JSON.stringify(params.rules),
        params.actorUserId,
        nowIso
      );

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: 'admin',
      examId: id,
      action: 'admin.exam_created',
      result: 'success',
      metadata: { examCode: params.examCode.trim(), title: params.title.trim() },
    });

    return { id, examCode: params.examCode.trim() };
  }

  async createConductor(params: {
    username: string;
    fullName: string;
    phoneRaw: string;
    password?: string;
    centreId: string;
    actorUserId: string;
  }) {
    if (params.password !== undefined && params.password.length < 10) {
      throw Object.assign(new Error('Password must be at least 10 characters.'), { statusCode: 400 });
    }
    const centre = this.db.prepare('SELECT id FROM centres WHERE id = ?').get(params.centreId);
    if (!centre) {
      throw Object.assign(new Error('Centre not found.'), { statusCode: 404 });
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const phoneE164 = normalizePhoneE164(params.phoneRaw, this.config.smsDefaultCountryCode);
    const pendingSetup = params.password === undefined;
    const passwordHash = pendingSetup ? '!PENDING_SETUP!' : await hashPassword(params.password!);

    this.db
      .prepare(
        `INSERT INTO users (
          id, role, username, full_name, phone_e164, phone_verified, password_hash,
          password_setup_required, mfa_secret_enc, mfa_enabled, centre_id, status,
          failed_login_attempts, locked_until, created_at, updated_at
        ) VALUES (?, 'conductor', ?, ?, ?, 1, ?, ?, NULL, 0, ?, 'active', 0, NULL, ?, ?)`
      )
      .run(
        id,
        params.username.trim(),
        params.fullName.trim(),
        phoneE164,
        passwordHash,
        pendingSetup ? 1 : 0,
        params.centreId,
        nowIso,
        nowIso
      );

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: 'admin',
      centreId: params.centreId,
      action: 'admin.conductor_created',
      result: 'success',
      metadata: { conductorUserId: id, username: params.username.trim(), pendingFirstTimeSetup: pendingSetup },
    });

    if (pendingSetup) {
      const issued = this.authService.issuePasswordSetupToken({
        userId: id,
        role: 'conductor',
        issuedBy: params.actorUserId,
      });
      return {
        id,
        username: params.username.trim(),
        centreId: params.centreId,
        setupCode: issued.setupCode,
        setupExpiresAt: issued.expiresAt,
      };
    }

    return { id, username: params.username.trim(), centreId: params.centreId };
  }

  issueUserSetupCode(params: { targetUserId: string; actorUserId: string; ttlMinutes?: number }) {
    const user = this.db
      .prepare("SELECT id, role FROM users WHERE id = ? AND role IN ('conductor', 'trustee', 'setter')")
      .get(params.targetUserId) as { id: string; role: 'conductor' | 'trustee' | 'setter' } | undefined;
    if (!user) {
      throw Object.assign(new Error('Target conductor, trustee, or setter account not found.'), { statusCode: 404 });
    }
    return this.authService.issuePasswordSetupToken({
      userId: user.id,
      role: user.role,
      ttlMinutes: params.ttlMinutes,
      issuedBy: params.actorUserId,
    });
  }

  assignConductorToExamCentre(params: {
    examId: string;
    centreId: string;
    conductorUserId: string;
    actorUserId: string;
  }) {
    const conductor = this.db
      .prepare("SELECT id, centre_id FROM users WHERE id = ? AND role = 'conductor'")
      .get(params.conductorUserId) as { id: string; centre_id: string | null } | undefined;

    if (!conductor || conductor.centre_id !== params.centreId) {
      throw Object.assign(new Error('Conductor does not belong to the specified centre.'), { statusCode: 400 });
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO exam_centres (id, exam_id, centre_id, conductor_user_id, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(exam_id, centre_id) DO UPDATE SET conductor_user_id = excluded.conductor_user_id`
      )
      .run(id, params.examId, params.centreId, params.conductorUserId, nowIso);

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: 'admin',
      examId: params.examId,
      centreId: params.centreId,
      action: 'admin.exam_centre_assigned',
      result: 'success',
      metadata: { conductorUserId: params.conductorUserId },
    });

    return { examId: params.examId, centreId: params.centreId, conductorUserId: params.conductorUserId };
  }

  setTrusteeStatus(params: { trusteeId: string; status: 'active' | 'suspended'; actorUserId: string }) {
    return runInTransaction(this.db, () => {
      const trustee = this.db
        .prepare('SELECT id, user_id, slot_number FROM trustees WHERE id = ?')
        .get(params.trusteeId) as { id: string; user_id: string; slot_number: number } | undefined;
      if (!trustee) {
        throw Object.assign(new Error('Trustee not found.'), { statusCode: 404 });
      }
      this.db.prepare('UPDATE trustees SET status = ? WHERE id = ?').run(params.status, params.trusteeId);
      if (params.status === 'suspended') {
        this.db
          .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
          .run(new Date().toISOString(), trustee.user_id);
      }

      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: 'admin',
        action: 'admin.trustee_status_changed',
        result: 'success',
        metadata: { trusteeId: params.trusteeId, slotNumber: trustee.slot_number, status: params.status },
      });

      return { trusteeId: params.trusteeId, status: params.status };
    });
  }

  updateOtpPolicy(policy: Partial<OtpPolicy>, actorUserId: string) {
    const current = this.otpService.getPolicy();
    const updated: OtpPolicy = {
      ttlSeconds: Math.max(60, Math.min(900, policy.ttlSeconds ?? current.ttlSeconds)),
      maxAttempts: Math.max(3, Math.min(10, policy.maxAttempts ?? current.maxAttempts)),
      resendCooldownSeconds: Math.max(
        10,
        Math.min(300, policy.resendCooldownSeconds ?? current.resendCooldownSeconds)
      ),
      maxSendsPer15Min: Math.max(2, Math.min(20, policy.maxSendsPer15Min ?? current.maxSendsPer15Min)),
    };

    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO system_policies (key, value_json, updated_by, updated_at)
         VALUES ('otp_policy', ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           value_json = excluded.value_json,
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at`
      )
      .run(JSON.stringify(updated), actorUserId, nowIso);

    this.audit.record({
      actorUserId,
      actorRole: 'admin',
      action: 'admin.otp_policy_updated',
      result: 'success',
      metadata: { ...updated },
    });

    return updated;
  }

  async createStudent(params: {
    fullName: string;
    registrationNumber: string;
    phoneRaw: string;
    password: string;
    centreId: string;
    examId: string;
    actorUserId: string;
  }) {
    return this.authService.registerStudent({
      ...params,
      createdByUserId: params.actorUserId,
      createdByRole: 'admin',
    });
  }

  getReportsSummary() {
    const examSummaries = this.db
      .prepare(
        `SELECT e.id, e.exam_code, e.title, e.subject_name, e.status,
                e.scheduled_start, e.scheduled_end, e.duration_minutes,
                (SELECT COUNT(*) FROM student_exam_assignments sea WHERE sea.exam_id = e.id) as assigned_students,
                (SELECT COUNT(*) FROM student_exam_assignments sea WHERE sea.exam_id = e.id AND sea.attendance_status = 'present') as present_students,
                (SELECT COUNT(*) FROM exam_submissions es WHERE es.exam_id = e.id) as submitted_count,
                (SELECT COUNT(*) FROM exam_submissions es WHERE es.exam_id = e.id AND es.submission_mode = 'auto_expired') as auto_submitted_count,
                (SELECT pv.lifecycle_state FROM paper_versions pv JOIN question_papers qp ON qp.id = pv.paper_id WHERE qp.exam_id = e.id AND pv.is_current = 1) as paper_lifecycle_state
         FROM examinations e
         ORDER BY e.scheduled_start DESC`
      )
      .all();

    const incidentSummary = this.db
      .prepare(
        `SELECT severity, COUNT(*) as count
         FROM security_incidents
         GROUP BY severity`
      )
      .all();

    const offlineSummary = this.db
      .prepare(
        `SELECT
           COUNT(*) as total_authorizations,
           SUM(CASE WHEN revoked_at IS NULL AND used_at IS NOT NULL THEN 1 ELSE 0 END) as consumed_count,
           SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END) as revoked_count
         FROM offline_release_authorizations`
      )
      .get();

    const setters = this.db
      .prepare(
        `SELECT u.id as user_id, qs.id as setter_id, qs.setter_code, u.username, u.full_name, u.password_setup_required, qs.status
         FROM question_setters qs
         JOIN users u ON u.id = qs.user_id
         ORDER BY qs.setter_code ASC`
      )
      .all();

    return {
      generatedAt: new Date().toISOString(),
      examSummaries,
      incidentSummary,
      offlineSummary,
      settersCount: setters.length,
    };
  }
}
