import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AuditService } from '../audit/auditService.js';
import type { LeakDetectionService } from '../security/leakDetectionService.js';
import { LOCKED_PAPER_STATES, type LockdownService } from '../security/lockdownService.js';
import type { TrusteeService } from '../trustee/trusteeService.js';

export class ConductorService {
  private leakDetection?: LeakDetectionService;
  private lockdown?: LockdownService;

  constructor(
    private readonly db: DatabaseSync,
    private readonly trusteeService: TrusteeService,
    private readonly audit: AuditService
  ) {}

  attachSecurityServices(leakDetection: LeakDetectionService, lockdown: LockdownService): void {
    this.leakDetection = leakDetection;
    this.lockdown = lockdown;
  }

  /**
   * Returns metadata ONLY for the conductor's server-assigned centre.
   * NEVER exposes question paper content, keys, attachments, or other centres.
   */
  getDashboard(conductorUserId: string, centreId: string | null) {
    if (!centreId) {
      throw Object.assign(new Error('Conductor has no assigned centre.'), { statusCode: 403 });
    }

    const centre = this.db.prepare('SELECT id, code, name, location FROM centres WHERE id = ?').get(centreId) as
      | { id: string; code: string; name: string; location: string }
      | undefined;

    if (!centre) {
      throw Object.assign(new Error('Assigned centre not found.'), { statusCode: 404 });
    }

    const assignedExams = this.db
      .prepare(
        `SELECT e.id as exam_id, e.exam_code, e.title, e.subject_name,
                e.scheduled_start, e.scheduled_end, e.duration_minutes, e.status
         FROM exam_centres ec
         JOIN examinations e ON e.id = ec.exam_id
         WHERE ec.centre_id = ? AND ec.conductor_user_id = ?
         ORDER BY e.scheduled_start ASC`
      )
      .all(centreId, conductorUserId) as Array<{
      exam_id: string;
      exam_code: string;
      title: string;
      subject_name: string;
      scheduled_start: string;
      scheduled_end: string;
      duration_minutes: number;
      status: string;
    }>;

    const now = new Date();
    const exams = assignedExams.map((ex) => {
      const release = this.trusteeService.verifyAuthorizedReleaseForExam(ex.exam_id, now);
      const lockState = this.lockdown?.getPaperLockState(ex.exam_id) ?? null;
      const lockdownActive = lockState ? LOCKED_PAPER_STATES.has(lockState.lifecycleState) : false;
      return {
        examId: ex.exam_id,
        examCode: ex.exam_code,
        title: ex.title,
        subjectName: ex.subject_name,
        scheduledStart: ex.scheduled_start,
        scheduledEnd: ex.scheduled_end,
        durationMinutes: ex.duration_minutes,
        examStatus: ex.status,
        releaseStatus: lockdownActive
          ? 'lockdown'
          : release.authorized
            ? 'authorized'
            : release.releaseRequest?.status ?? 'unrequested',
        paperLifecycleState: lockState?.lifecycleState ?? 'DRAFT',
        lockdownActive,
        approvalsCount: release.approveCount,
        requiredApprovals: release.releaseRequest?.required_approvals ?? 3,
      };
    });

    const students = this.db
      .prepare(
        `SELECT sea.id as assignment_id, sea.exam_id, sea.student_user_id,
                sea.attendance_status, sea.verified_at,
                u.full_name, sp.registration_number, e.exam_code,
                CASE WHEN es.id IS NOT NULL THEN 1 ELSE 0 END as submitted
         FROM student_exam_assignments sea
         JOIN exam_centres ec ON ec.exam_id = sea.exam_id AND ec.centre_id = sea.centre_id
         JOIN users u ON u.id = sea.student_user_id
         JOIN student_profiles sp ON sp.user_id = u.id
         JOIN examinations e ON e.id = sea.exam_id
         LEFT JOIN exam_submissions es ON es.student_user_id = sea.student_user_id AND es.exam_id = sea.exam_id
         WHERE sea.centre_id = ? AND ec.conductor_user_id = ?
         ORDER BY sp.registration_number ASC`
      )
      .all(centreId, conductorUserId);

    const reports = this.db
      .prepare(
        `SELECT sr.id, sr.exam_id, sr.student_user_id, sr.severity, sr.description, sr.created_at,
                e.exam_code, sp.registration_number as student_registration_number
         FROM suspicious_reports sr
         JOIN examinations e ON e.id = sr.exam_id
         LEFT JOIN student_profiles sp ON sp.user_id = sr.student_user_id
         WHERE sr.centre_id = ?
         ORDER BY sr.created_at DESC LIMIT 50`
      )
      .all(centreId);

    const securityAlerts = this.db
      .prepare(
        `SELECT event_id, timestamp, actor_role, exam_id, action, result, metadata_json
         FROM audit_logs
         WHERE centre_id = ? AND result IN ('denied', 'failure')
         ORDER BY id DESC LIMIT 25`
      )
      .all(centreId);

    const typedStudents = students as Array<{ attendance_status: string; submitted: number }>;
    const readinessSummary = {
      totalStudents: typedStudents.length,
      presentCount: typedStudents.filter((s) => s.attendance_status === 'present').length,
      absentCount: typedStudents.filter((s) => s.attendance_status === 'absent').length,
      flaggedCount: typedStudents.filter((s) => s.attendance_status === 'flagged').length,
      pendingCount: typedStudents.filter((s) => s.attendance_status === 'pending').length,
      submittedCount: typedStudents.filter((s) => s.submitted === 1).length,
      anyLockdown: exams.some((ex) => ex.lockdownActive),
      allExamsReleased: exams.length > 0 && exams.every((ex) => ex.releaseStatus === 'authorized'),
    };

    return { centre, exams, students, reports, securityAlerts, readinessSummary };
  }

  markAttendance(params: {
    conductorUserId: string;
    conductorCentreId: string | null;
    assignmentId: string;
    status: 'present' | 'absent' | 'flagged';
  }) {
    if (!params.conductorCentreId) {
      throw Object.assign(new Error('Conductor centre missing.'), { statusCode: 403 });
    }

    const row = this.db
      .prepare(
        `SELECT sea.id, sea.centre_id, sea.exam_id, sea.student_user_id, ec.conductor_user_id
         FROM student_exam_assignments sea
         LEFT JOIN exam_centres ec ON ec.exam_id = sea.exam_id AND ec.centre_id = sea.centre_id
         WHERE sea.id = ?`
      )
      .get(params.assignmentId) as
      | {
          id: string;
          centre_id: string;
          exam_id: string;
          student_user_id: string;
          conductor_user_id: string | null;
        }
      | undefined;

    if (!row) {
      throw Object.assign(new Error('Student assignment not found.'), { statusCode: 404 });
    }

    if (row.centre_id !== params.conductorCentreId || row.conductor_user_id !== params.conductorUserId) {
      this.audit.record({
        actorUserId: params.conductorUserId,
        actorRole: 'conductor',
        examId: row.exam_id,
        centreId: params.conductorCentreId,
        action: 'centre_isolation.denied',
        result: 'denied',
        metadata: { targetAssignmentId: params.assignmentId, targetCentreId: row.centre_id },
      });
      void this.leakDetection?.evaluateSignal({
        type: 'centre.cross_access_attempt',
        examId: row.exam_id,
        actorUserId: params.conductorUserId,
        actorRole: 'conductor',
        details: `Conductor at centre ${params.conductorCentreId} probed student assignment in centre ${row.centre_id}.`,
      });
      throw Object.assign(new Error('Forbidden: cannot access students from another centre.'), {
        statusCode: 403,
      });
    }

    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE student_exam_assignments
         SET attendance_status = ?, verified_by_conductor_id = ?, verified_at = ?
         WHERE id = ? AND centre_id = ?`
      )
      .run(params.status, params.conductorUserId, nowIso, params.assignmentId, params.conductorCentreId);

    this.audit.record({
      actorUserId: params.conductorUserId,
      actorRole: 'conductor',
      examId: row.exam_id,
      centreId: params.conductorCentreId,
      action: 'conductor.attendance_verified',
      result: 'success',
      metadata: { assignmentId: params.assignmentId, studentUserId: row.student_user_id, status: params.status },
    });

    return { assignmentId: params.assignmentId, attendanceStatus: params.status, verifiedAt: nowIso };
  }

  reportSuspiciousActivity(params: {
    conductorUserId: string;
    conductorCentreId: string | null;
    examId: string;
    studentUserId?: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    description: string;
  }) {
    if (!params.conductorCentreId) {
      throw Object.assign(new Error('Conductor centre missing.'), { statusCode: 403 });
    }

    const examCentre = this.db
      .prepare('SELECT id FROM exam_centres WHERE exam_id = ? AND centre_id = ? AND conductor_user_id = ?')
      .get(params.examId, params.conductorCentreId, params.conductorUserId);

    if (!examCentre) {
      this.audit.record({
        actorUserId: params.conductorUserId,
        actorRole: 'conductor',
        examId: params.examId,
        centreId: params.conductorCentreId,
        action: 'centre_isolation.denied',
        result: 'denied',
        metadata: { reason: 'conductor_not_assigned_to_exam_centre' },
      });
      throw Object.assign(new Error('Forbidden: examination is not assigned to your centre.'), {
        statusCode: 403,
      });
    }

    if (params.studentUserId) {
      const studentInCentre = this.db
        .prepare('SELECT id FROM student_exam_assignments WHERE student_user_id = ? AND exam_id = ? AND centre_id = ?')
        .get(params.studentUserId, params.examId, params.conductorCentreId);
      if (!studentInCentre) {
        throw Object.assign(new Error('Forbidden: student is not in your centre.'), { statusCode: 403 });
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO suspicious_reports (
          id, centre_id, exam_id, conductor_user_id, student_user_id, severity, description, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.conductorCentreId,
        params.examId,
        params.conductorUserId,
        params.studentUserId ?? null,
        params.severity,
        params.description.trim(),
        nowIso
      );

    this.audit.record({
      actorUserId: params.conductorUserId,
      actorRole: 'conductor',
      examId: params.examId,
      centreId: params.conductorCentreId,
      action: 'conductor.suspicious_report',
      result: 'success',
      metadata: { reportId: id, severity: params.severity, studentUserId: params.studentUserId ?? null },
    });

    return { id, createdAt: nowIso };
  }
}
