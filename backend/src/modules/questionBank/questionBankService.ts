import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import {
  decryptStringAtRest,
  encryptStringAtRest,
  hashPassword,
} from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { PaperService } from '../paper/paperService.js';

export const MAX_TOPICS = 10;
export const MAX_SETTERS = 45;
export const MAX_SUBMISSIONS_PER_SETTER = 75; // 45 * 75 = 3,375 total submissions
export const DEFAULT_MIN_APPROVED_BANK_TARGET = 3000;
export const PAPER_TOTAL_QUESTIONS = 90;
export const PAPER_QUESTIONS_PER_TOPIC = 9;
export const PAPER_MARKS_PER_QUESTION = 1;
export const PAPER_MAX_QUESTIONS_PER_SETTER = 6;
export const PAPER_MIN_DISTINCT_SETTERS = 15;

export type QuestionDifficulty = 'easy' | 'medium' | 'hard';
export type QuestionApprovalStatus = 'submitted' | 'approved' | 'rejected' | 'archived';
export type AnswerOption = 'A' | 'B' | 'C' | 'D';

export interface ApprovedQuestionRow {
  id: string;
  question_code: string;
  topic_id: string;
  setter_id: string;
  question_text: string;
  option_a: string;
  option_b: string;
  option_c: string;
  option_d: string;
  marks: number;
  difficulty: QuestionDifficulty;
  approval_status: QuestionApprovalStatus;
}

export interface PaperValidationReport {
  examId: string;
  generatedPaperId: string;
  paperVersionId: string;
  versionNumber: number;
  totalQuestions: number;
  totalMarks: number;
  distinctTopics: number;
  questionsPerTopic: Record<string, number>;
  distinctSetters: number;
  maxQuestionsByAnySetter: number;
  questionsPerSetter: Record<string, number>;
  valid: boolean;
  checkedAt: string;
  failures: string[];
}

function csprngShuffle<T>(items: T[]): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
  return arr;
}

export class QuestionBankService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
    private readonly paperService: PaperService
  ) {}

  getQuestionBankPolicy(): { minApprovedBankTarget: number; requireMinApprovedBankForGeneration: boolean } {
    const row = this.db
      .prepare("SELECT value_json FROM system_policies WHERE key = 'question_bank_policy'")
      .get() as { value_json: string } | undefined;
    if (!row) {
      return {
        minApprovedBankTarget: DEFAULT_MIN_APPROVED_BANK_TARGET,
        requireMinApprovedBankForGeneration: false,
      };
    }
    const parsed = JSON.parse(row.value_json) as {
      minApprovedBankTarget?: number;
      requireMinApprovedBankForGeneration?: boolean;
    };
    return {
      minApprovedBankTarget: parsed.minApprovedBankTarget ?? DEFAULT_MIN_APPROVED_BANK_TARGET,
      requireMinApprovedBankForGeneration: Boolean(parsed.requireMinApprovedBankForGeneration),
    };
  }

  updateQuestionBankPolicy(params: {
    minApprovedBankTarget: number;
    requireMinApprovedBankForGeneration: boolean;
    actorUserId: string;
    actorRole: string;
  }) {
    if (params.minApprovedBankTarget < 90 || params.minApprovedBankTarget > 10000) {
      throw Object.assign(new Error('minApprovedBankTarget must be between 90 and 10000.'), { statusCode: 400 });
    }
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO system_policies (key, value_json, updated_by, updated_at)
         VALUES ('question_bank_policy', ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           value_json = excluded.value_json,
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at`
      )
      .run(
        JSON.stringify({
          minApprovedBankTarget: params.minApprovedBankTarget,
          requireMinApprovedBankForGeneration: params.requireMinApprovedBankForGeneration,
        }),
        params.actorUserId,
        now
      );

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: 'admin.question_bank_policy.updated',
      result: 'success',
      metadata: {
        minApprovedBankTarget: params.minApprovedBankTarget,
        requireMinApprovedBankForGeneration: params.requireMinApprovedBankForGeneration,
      },
    });
  }

  createTopic(params: {
    topicNumber: number;
    code: string;
    name: string;
    actorUserId: string;
    actorRole: string;
  }) {
    if (!Number.isInteger(params.topicNumber) || params.topicNumber < 1 || params.topicNumber > MAX_TOPICS) {
      throw Object.assign(new Error(`topicNumber must be between 1 and ${MAX_TOPICS}.`), { statusCode: 400 });
    }
    const countRow = this.db.prepare('SELECT COUNT(*) as c FROM topics').get() as { c: number };
    if (countRow.c >= MAX_TOPICS) {
      throw Object.assign(new Error(`Maximum of ${MAX_TOPICS} topics already configured.`), { statusCode: 409 });
    }
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    this.db
      .prepare('INSERT INTO topics (id, topic_number, code, name, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, params.topicNumber, params.code.trim().toUpperCase(), params.name.trim(), createdAt);

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: 'admin.topic.created',
      result: 'success',
      metadata: { topicId: id, topicNumber: params.topicNumber, code: params.code.trim().toUpperCase() },
    });
    return { id, topicNumber: params.topicNumber, code: params.code.trim().toUpperCase(), name: params.name.trim() };
  }

  ensureDefaultTenTopics(actorUserId: string, actorRole: string) {
    const existing = this.listTopics();
    if (existing.length === MAX_TOPICS) return existing;

    const defaults = [
      { topicNumber: 1, code: 'TOP-01', name: 'Algorithms & Complexity' },
      { topicNumber: 2, code: 'TOP-02', name: 'Data Structures' },
      { topicNumber: 3, code: 'TOP-03', name: 'Operating Systems' },
      { topicNumber: 4, code: 'TOP-04', name: 'Computer Networks' },
      { topicNumber: 5, code: 'TOP-05', name: 'Database Systems' },
      { topicNumber: 6, code: 'TOP-06', name: 'Applied Cryptography' },
      { topicNumber: 7, code: 'TOP-07', name: 'Software Engineering' },
      { topicNumber: 8, code: 'TOP-08', name: 'Web & API Security' },
      { topicNumber: 9, code: 'TOP-09', name: 'Distributed Systems' },
      { topicNumber: 10, code: 'TOP-10', name: 'Discrete Mathematics' },
    ];

    const existingNums = new Set(existing.map((t) => t.topic_number));
    const createdAt = new Date().toISOString();
    for (const d of defaults) {
      if (!existingNums.has(d.topicNumber)) {
        this.db
          .prepare('INSERT INTO topics (id, topic_number, code, name, created_at) VALUES (?, ?, ?, ?, ?)')
          .run(crypto.randomUUID(), d.topicNumber, d.code, d.name, createdAt);
      }
    }
    this.audit.record({
      actorUserId,
      actorRole,
      action: 'admin.topics.initialized',
      result: 'success',
      metadata: { totalTopics: MAX_TOPICS },
    });
    return this.listTopics();
  }

  listTopics() {
    return this.db
      .prepare('SELECT id, topic_number, code, name, created_at FROM topics ORDER BY topic_number ASC')
      .all() as Array<{ id: string; topic_number: number; code: string; name: string; created_at: string }>;
  }

  async registerSetter(params: {
    username: string;
    fullName: string;
    email?: string;
    phoneE164: string;
    password?: string;
    setterCode: string;
    subjectSpecialty: string;
    actorUserId: string;
    actorRole: string;
  }) {
    if (params.password !== undefined && params.password.length < 10) {
      throw Object.assign(new Error('Password must be at least 10 characters long.'), { statusCode: 400 });
    }
    const pendingSetup = params.password === undefined;
    const passwordHash = pendingSetup ? '!PENDING_SETUP!' : await hashPassword(params.password!);
    const now = new Date().toISOString();
    const userId = crypto.randomUUID();
    const setterId = crypto.randomUUID();
    const code = params.setterCode.trim().toUpperCase();

    runInTransaction(this.db, () => {
      const countRow = this.db.prepare('SELECT COUNT(*) as c FROM question_setters').get() as { c: number };
      if (countRow.c >= MAX_SETTERS) {
        throw Object.assign(
          new Error(`Maximum limit of ${MAX_SETTERS} question setters reached.`),
          { statusCode: 409 }
        );
      }

      this.db
        .prepare(
          `INSERT INTO users (
            id, role, username, full_name, email, phone_e164, phone_verified,
            password_hash, password_setup_required, mfa_enabled, centre_id, status, created_at, updated_at
          ) VALUES (?, 'setter', ?, ?, ?, ?, 1, ?, ?, 0, NULL, 'active', ?, ?)`
        )
        .run(
          userId,
          params.username.trim(),
          params.fullName.trim(),
          params.email?.trim() ?? null,
          params.phoneE164.trim(),
          passwordHash,
          pendingSetup ? 1 : 0,
          now,
          now
        );

      this.db
        .prepare(
          `INSERT INTO question_setters (id, user_id, setter_code, subject_specialty, max_submissions, status, created_at)
           VALUES (?, ?, ?, ?, ?, 'active', ?)`
        )
        .run(setterId, userId, code, params.subjectSpecialty.trim(), MAX_SUBMISSIONS_PER_SETTER, now);
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: 'admin.setter.created',
      result: 'success',
      metadata: { setterId, setterCode: code, username: params.username.trim(), pendingSetup },
    });

    return {
      setterId,
      userId,
      setterCode: code,
      username: params.username.trim(),
      maxSubmissions: MAX_SUBMISSIONS_PER_SETTER,
      pendingSetup,
    };
  }

  setSetterStatus(params: {
    setterId: string;
    status: 'active' | 'suspended';
    actorUserId: string;
    actorRole: string;
  }) {
    const row = this.db
      .prepare('SELECT id, user_id FROM question_setters WHERE id = ?')
      .get(params.setterId) as { id: string; user_id: string } | undefined;
    if (!row) {
      throw Object.assign(new Error('Setter not found.'), { statusCode: 404 });
    }
    runInTransaction(this.db, () => {
      this.db.prepare('UPDATE question_setters SET status = ? WHERE id = ?').run(params.status, params.setterId);
      this.db.prepare('UPDATE users SET status = ?, updated_at = ? WHERE id = ?').run(
        params.status === 'active' ? 'active' : 'suspended',
        new Date().toISOString(),
        row.user_id
      );
    });
    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: 'admin.setter.status_updated',
      result: 'success',
      metadata: { setterId: params.setterId, status: params.status },
    });
  }

  listSetters() {
    return this.db
      .prepare(
        `SELECT qs.id as setter_id, qs.user_id, qs.setter_code, qs.subject_specialty,
                qs.max_submissions, qs.status, qs.created_at,
                u.username, u.full_name, u.password_setup_required,
                COUNT(qb.id) as total_submissions,
                SUM(CASE WHEN qb.approval_status = 'submitted' THEN 1 ELSE 0 END) as submitted_count,
                SUM(CASE WHEN qb.approval_status = 'approved' THEN 1 ELSE 0 END) as approved_count,
                SUM(CASE WHEN qb.approval_status = 'rejected' THEN 1 ELSE 0 END) as rejected_count,
                SUM(CASE WHEN qb.approval_status = 'archived' THEN 1 ELSE 0 END) as archived_count
         FROM question_setters qs
         JOIN users u ON u.id = qs.user_id
         LEFT JOIN question_bank qb ON qb.setter_id = qs.id
         GROUP BY qs.id
         ORDER BY qs.setter_code ASC`
      )
      .all() as Array<Record<string, unknown>>;
  }

  getSetterProfileByUserId(userId: string) {
    return this.db
      .prepare(
        `SELECT qs.id as setter_id, qs.user_id, qs.setter_code, qs.subject_specialty,
                qs.max_submissions, qs.status,
                COUNT(qb.id) as total_submissions
         FROM question_setters qs
         LEFT JOIN question_bank qb ON qb.setter_id = qs.id
         WHERE qs.user_id = ?
         GROUP BY qs.id`
      )
      .get(userId) as
      | {
          setter_id: string;
          user_id: string;
          setter_code: string;
          subject_specialty: string;
          max_submissions: number;
          status: string;
          total_submissions: number;
        }
      | undefined;
  }

  submitQuestion(params: {
    actorUserId: string;
    topicId: string;
    questionText: string;
    optionA: string;
    optionB: string;
    optionC: string;
    optionD: string;
    correctAnswer: AnswerOption;
    difficulty: QuestionDifficulty;
    marks?: number;
  }) {
    const marks = params.marks ?? 1;
    if (marks !== 1) {
      throw Object.assign(new Error('Each examination question must carry exactly 1 mark.'), { statusCode: 400 });
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const encryptedAnswer = encryptStringAtRest(params.correctAnswer, this.config.paperKek);

    let setterCode = '';
    let setterId = '';
    let questionCode = '';

    runInTransaction(this.db, () => {
      const setter = this.db
        .prepare('SELECT id, setter_code, max_submissions, status FROM question_setters WHERE user_id = ?')
        .get(params.actorUserId) as
        | { id: string; setter_code: string; max_submissions: number; status: string }
        | undefined;
      if (!setter || setter.status !== 'active') {
        throw Object.assign(new Error('Active question setter account required.'), { statusCode: 403 });
      }

      const topic = this.db.prepare('SELECT id FROM topics WHERE id = ?').get(params.topicId) as
        | { id: string }
        | undefined;
      if (!topic) {
        throw Object.assign(new Error('Topic not found.'), { statusCode: 404 });
      }

      const countRow = this.db
        .prepare('SELECT COUNT(*) as c FROM question_bank WHERE setter_id = ?')
        .get(setter.id) as { c: number };
      if (countRow.c >= setter.max_submissions) {
        throw Object.assign(
          new Error(`Setter submission limit (${setter.max_submissions} questions) reached.`),
          { statusCode: 409 }
        );
      }

      setterId = setter.id;
      setterCode = setter.setter_code;
      const seq = String(countRow.c + 1).padStart(2, '0');
      questionCode = `${setterCode}-Q${seq}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

      this.db
        .prepare(
          `INSERT INTO question_bank (
            id, question_code, topic_id, setter_id, question_text,
            option_a, option_b, option_c, option_d, correct_answer_enc,
            marks, difficulty, approval_status, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'submitted', ?, ?)`
        )
        .run(
          id,
          questionCode,
          params.topicId,
          setter.id,
          params.questionText.trim(),
          params.optionA.trim(),
          params.optionB.trim(),
          params.optionC.trim(),
          params.optionD.trim(),
          encryptedAnswer,
          params.difficulty,
          now,
          now
        );
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: 'setter',
      action: 'setter.question.submitted',
      result: 'success',
      metadata: { questionId: id, questionCode, setterId, topicId: params.topicId },
    });

    return {
      questionId: id,
      questionCode,
      setterId,
      topicId: params.topicId,
      approvalStatus: 'submitted' as QuestionApprovalStatus,
      marks: 1,
    };
  }

  editOwnQuestion(params: {
    actorUserId: string;
    questionId: string;
    questionText: string;
    optionA: string;
    optionB: string;
    optionC: string;
    optionD: string;
    correctAnswer: AnswerOption;
    difficulty: QuestionDifficulty;
  }) {
    const setter = this.db
      .prepare('SELECT id, status FROM question_setters WHERE user_id = ?')
      .get(params.actorUserId) as { id: string; status: string } | undefined;
    if (!setter || setter.status !== 'active') {
      throw Object.assign(new Error('Active setter profile required.'), { statusCode: 403 });
    }

    const q = this.db
      .prepare('SELECT id, setter_id, approval_status FROM question_bank WHERE id = ?')
      .get(params.questionId) as { id: string; setter_id: string; approval_status: QuestionApprovalStatus } | undefined;
    if (!q) {
      throw Object.assign(new Error('Question not found.'), { statusCode: 404 });
    }
    if (q.setter_id !== setter.id) {
      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: 'setter',
        action: 'setter.question.edit_other_denied',
        result: 'denied',
        metadata: { questionId: params.questionId, ownerSetterId: q.setter_id },
      });
      throw Object.assign(new Error('Forbidden: setters cannot edit another setter’s submission.'), { statusCode: 403 });
    }
    if (q.approval_status === 'approved' || q.approval_status === 'archived') {
      throw Object.assign(new Error('Approved or archived questions cannot be edited directly by setter.'), {
        statusCode: 409,
      });
    }

    const encryptedAnswer = encryptStringAtRest(params.correctAnswer, this.config.paperKek);
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE question_bank
         SET question_text = ?, option_a = ?, option_b = ?, option_c = ?, option_d = ?,
             correct_answer_enc = ?, difficulty = ?, approval_status = 'submitted', updated_at = ?
         WHERE id = ?`
      )
      .run(
        params.questionText.trim(),
        params.optionA.trim(),
        params.optionB.trim(),
        params.optionC.trim(),
        params.optionD.trim(),
        encryptedAnswer,
        params.difficulty,
        now,
        params.questionId
      );

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: 'setter',
      action: 'setter.question.edited',
      result: 'success',
      metadata: { questionId: params.questionId },
    });
  }

  reviewQuestion(params: {
    questionId: string;
    decision: 'approved' | 'rejected' | 'archived';
    notes?: string;
    actorUserId: string;
    actorRole: string;
  }) {
    const q = this.db
      .prepare(
        `SELECT qb.id, qb.setter_id, qb.approval_status, qs.user_id as setter_user_id
         FROM question_bank qb
         JOIN question_setters qs ON qs.id = qb.setter_id
         WHERE qb.id = ?`
      )
      .get(params.questionId) as
      | { id: string; setter_id: string; approval_status: QuestionApprovalStatus; setter_user_id: string }
      | undefined;
    if (!q) {
      throw Object.assign(new Error('Question not found.'), { statusCode: 404 });
    }
    if (q.setter_user_id === params.actorUserId) {
      this.audit.record({
        actorUserId: params.actorUserId,
        actorRole: params.actorRole,
        action: 'question.review.self_approval_denied',
        result: 'denied',
        metadata: { questionId: params.questionId },
      });
      throw Object.assign(new Error('Setters cannot approve or review their own questions.'), { statusCode: 403 });
    }

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE question_bank
         SET approval_status = ?, reviewed_by = ?, reviewed_at = ?, review_notes = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(params.decision, params.actorUserId, now, params.notes?.trim() ?? null, now, params.questionId);

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: `admin.question.${params.decision}`,
      result: 'success',
      metadata: { questionId: params.questionId, setterId: q.setter_id },
    });
  }

  reviewQuestionsBatch(params: {
    questionIds: string[];
    decision: 'approved' | 'rejected' | 'archived';
    notes?: string;
    actorUserId: string;
    actorRole: string;
  }) {
    const now = new Date().toISOString();
    let updated = 0;

    runInTransaction(this.db, () => {
      const checkStmt = this.db.prepare(
        `SELECT qb.id, qs.user_id as setter_user_id
         FROM question_bank qb JOIN question_setters qs ON qs.id = qb.setter_id
         WHERE qb.id = ?`
      );
      const updStmt = this.db.prepare(
        `UPDATE question_bank
         SET approval_status = ?, reviewed_by = ?, reviewed_at = ?, review_notes = ?, updated_at = ?
         WHERE id = ?`
      );
      for (const qid of params.questionIds) {
        const row = checkStmt.get(qid) as { id: string; setter_user_id: string } | undefined;
        if (!row) {
          throw Object.assign(new Error(`Question not found: ${qid}`), { statusCode: 404 });
        }
        if (row.setter_user_id === params.actorUserId) {
          throw Object.assign(new Error('Self-approval of questions is prohibited.'), { statusCode: 403 });
        }
        updStmt.run(params.decision, params.actorUserId, now, params.notes?.trim() ?? null, now, qid);
        updated++;
      }
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      action: `admin.question.batch_${params.decision}`,
      result: 'success',
      metadata: { count: updated },
    });

    return { updated };
  }

  listOwnSubmissions(actorUserId: string) {
    const setter = this.getSetterProfileByUserId(actorUserId);
    if (!setter) {
      throw Object.assign(new Error('Setter profile not found.'), { statusCode: 404 });
    }
    const questions = this.db
      .prepare(
        `SELECT qb.id, qb.question_code, qb.topic_id, t.code as topic_code, t.name as topic_name,
                qb.question_text, qb.option_a, qb.option_b, qb.option_c, qb.option_d,
                qb.marks, qb.difficulty, qb.approval_status, qb.review_notes, qb.created_at, qb.updated_at
         FROM question_bank qb
         JOIN topics t ON t.id = qb.topic_id
         WHERE qb.setter_id = ?
         ORDER BY qb.created_at DESC`
      )
      .all(setter.setter_id) as Array<Record<string, unknown>>;

    return { setter, questions };
  }

  listQuestionsForAdmin(filters?: {
    status?: QuestionApprovalStatus;
    topicId?: string;
    search?: string;
    limit?: number;
    offset?: number;
  }) {
    const clauses: string[] = [];
    const args: Array<string | number> = [];
    if (filters?.status) {
      clauses.push('qb.approval_status = ?');
      args.push(filters.status);
    }
    if (filters?.topicId) {
      clauses.push('qb.topic_id = ?');
      args.push(filters.topicId);
    }
    if (filters?.search && filters.search.trim()) {
      const term = `%${filters.search.trim()}%`;
      clauses.push('(qb.question_code LIKE ? OR qb.question_text LIKE ? OR qs.setter_code LIKE ?)');
      args.push(term, term, term);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters?.limit ?? 100, 1), 500);
    const offset = Math.max(filters?.offset ?? 0, 0);

    return this.db
      .prepare(
        `SELECT qb.id, qb.question_code, qb.topic_id, t.code as topic_code, t.name as topic_name,
                qb.setter_id, qs.setter_code, qb.question_text,
                qb.marks, qb.difficulty, qb.approval_status, qb.review_notes, qb.created_at, qb.updated_at
         FROM question_bank qb
         JOIN topics t ON t.id = qb.topic_id
         JOIN question_setters qs ON qs.id = qb.setter_id
         ${where}
         ORDER BY qb.created_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...args, limit, offset) as Array<Record<string, unknown>>;
  }

  getQuestionBankOverview() {
    const policy = this.getQuestionBankPolicy();
    const counts = this.db
      .prepare(
        `SELECT
           COUNT(*) as total_submissions,
           SUM(CASE WHEN approval_status = 'submitted' THEN 1 ELSE 0 END) as submitted_count,
           SUM(CASE WHEN approval_status = 'approved' THEN 1 ELSE 0 END) as approved_count,
           SUM(CASE WHEN approval_status = 'rejected' THEN 1 ELSE 0 END) as rejected_count,
           SUM(CASE WHEN approval_status = 'archived' THEN 1 ELSE 0 END) as archived_count
         FROM question_bank`
      )
      .get() as {
      total_submissions: number;
      submitted_count: number | null;
      approved_count: number | null;
      rejected_count: number | null;
      archived_count: number | null;
    };

    const topicsCount = (this.db.prepare('SELECT COUNT(*) as c FROM topics').get() as { c: number }).c;
    const settersCount = (this.db.prepare('SELECT COUNT(*) as c FROM question_setters').get() as { c: number }).c;
    const byTopic = this.db
      .prepare(
        `SELECT t.id as topic_id, t.topic_number, t.code, t.name,
                COUNT(qb.id) as total,
                SUM(CASE WHEN qb.approval_status = 'approved' THEN 1 ELSE 0 END) as approved
         FROM topics t
         LEFT JOIN question_bank qb ON qb.topic_id = t.id
         GROUP BY t.id
         ORDER BY t.topic_number ASC`
      )
      .all() as Array<{
      topic_id: string;
      topic_number: number;
      code: string;
      name: string;
      total: number;
      approved: number | null;
    }>;

    const approvedCount = Number(counts.approved_count ?? 0);
    return {
      topicsCount,
      maxTopics: MAX_TOPICS,
      settersCount,
      maxSetters: MAX_SETTERS,
      maxSubmissionsPerSetter: MAX_SUBMISSIONS_PER_SETTER,
      maxTotalCapacity: MAX_SETTERS * MAX_SUBMISSIONS_PER_SETTER,
      totalSubmissions: Number(counts.total_submissions ?? 0),
      submittedCount: Number(counts.submitted_count ?? 0),
      approvedCount,
      rejectedCount: Number(counts.rejected_count ?? 0),
      archivedCount: Number(counts.archived_count ?? 0),
      minApprovedBankTarget: policy.minApprovedBankTarget,
      requireMinApprovedBankForGeneration: policy.requireMinApprovedBankForGeneration,
      isApprovedBankTargetMet: approvedCount >= policy.minApprovedBankTarget,
      topicsBreakdown: byTopic.map((t) => ({
        topicId: t.topic_id,
        topicNumber: t.topic_number,
        code: t.code,
        name: t.name,
        total: Number(t.total),
        approved: Number(t.approved ?? 0),
      })),
    };
  }

  /**
   * Generates a 90-question paper enforcing:
   * - Exactly 10 topics
   * - Exactly 9 approved questions per topic (90 total)
   * - Exactly 1 mark per question (90 total marks)
   * - Maximum 6 questions from any single setter (>= 15 distinct setters)
   * - Zero unapproved or duplicate questions
   * - Encrypts paper via existing PaperService AES-256-GCM envelope workflow (without leaking answer keys)
   */
  generateExamPaper(params: {
    examId: string;
    actorUserId: string;
    actorRole: string;
    enforceMinApprovedBankTarget?: boolean;
  }): {
    generatedPaperId: string;
    paperVersionId: string;
    versionNumber: number;
    plaintextSha256: string;
    validationReport: PaperValidationReport;
  } {
    const exam = this.db
      .prepare('SELECT id, title, subject_name FROM examinations WHERE id = ?')
      .get(params.examId) as { id: string; title: string; subject_name: string } | undefined;
    if (!exam) {
      throw Object.assign(new Error('Examination not found.'), { statusCode: 404 });
    }

    const topics = this.listTopics();
    if (topics.length !== MAX_TOPICS) {
      throw Object.assign(
        new Error(`Paper generation requires exactly ${MAX_TOPICS} topics (found ${topics.length}).`),
        { statusCode: 400 }
      );
    }

    const policy = this.getQuestionBankPolicy();
    const approvedRows = this.db
      .prepare(
        `SELECT id, question_code, topic_id, setter_id, question_text,
                option_a, option_b, option_c, option_d, marks, difficulty, approval_status
         FROM question_bank
         WHERE approval_status = 'approved' AND marks = 1`
      )
      .all() as unknown as ApprovedQuestionRow[];

    if (
      (params.enforceMinApprovedBankTarget ?? policy.requireMinApprovedBankForGeneration) &&
      approvedRows.length < policy.minApprovedBankTarget
    ) {
      throw Object.assign(
        new Error(
          `Approved question bank (${approvedRows.length}) does not meet minimum threshold (${policy.minApprovedBankTarget}).`
        ),
        { statusCode: 400 }
      );
    }

    const byTopic = new Map<string, ApprovedQuestionRow[]>();
    for (const t of topics) byTopic.set(t.id, []);
    for (const q of approvedRows) {
      byTopic.get(q.topic_id)?.push(q);
    }

    for (const t of topics) {
      const pool = byTopic.get(t.id) ?? [];
      if (pool.length < PAPER_QUESTIONS_PER_TOPIC) {
        throw Object.assign(
          new Error(
            `Insufficient approved questions in topic '${t.name}' (${pool.length}/${PAPER_QUESTIONS_PER_TOPIC} required).`
          ),
          { statusCode: 400 }
        );
      }
    }

    const selected = this.select90QuestionsConstrained(topics.map((t) => t.id), byTopic);
    const validation = this.validateSelectedQuestions(selected, topics.map((t) => t.id));
    if (!validation.valid) {
      throw Object.assign(
        new Error(`Generated paper failed backend validation: ${validation.failures.join('; ')}`),
        { statusCode: 400 }
      );
    }

    const topicNameById = new Map(topics.map((t) => [t.id, t.name]));
    const uploaded = this.paperService.uploadEncryptedPaperVersion({
      examId: exam.id,
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      payload: {
        title: exam.title,
        subject: exam.subject_name,
        instructions: [
          'Answer all 90 multiple-choice questions across 10 topics.',
          'Each question carries 1 mark (Total Marks: 90).',
          'Confidentiality watermark is embedded per authenticated student session.',
        ],
        questions: selected.map((q) => ({
          id: q.id,
          prompt: `[${topicNameById.get(q.topic_id) ?? 'Topic'}] ${q.question_text}`,
          options: [`A. ${q.option_a}`, `B. ${q.option_b}`, `C. ${q.option_c}`, `D. ${q.option_d}`],
          marks: q.marks,
        })),
      },
    });

    const generatedPaperId = crypto.randomUUID();
    const now = new Date().toISOString();
    const report: PaperValidationReport = {
      examId: exam.id,
      generatedPaperId,
      paperVersionId: uploaded.paperVersionId,
      versionNumber: uploaded.versionNumber,
      totalQuestions: validation.totalQuestions,
      totalMarks: validation.totalMarks,
      distinctTopics: validation.distinctTopics,
      questionsPerTopic: validation.questionsPerTopic,
      distinctSetters: validation.distinctSetters,
      maxQuestionsByAnySetter: validation.maxQuestionsByAnySetter,
      questionsPerSetter: validation.questionsPerSetter,
      valid: true,
      checkedAt: now,
      failures: [],
    };

    runInTransaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO generated_papers (
            id, exam_id, paper_version_id, total_questions, total_marks,
            distinct_setters, validation_report_json, generated_by, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          generatedPaperId,
          exam.id,
          uploaded.paperVersionId,
          report.totalQuestions,
          report.totalMarks,
          report.distinctSetters,
          JSON.stringify(report),
          params.actorUserId,
          now
        );

      const qStmt = this.db.prepare(
        `INSERT INTO generated_paper_questions (
          id, generated_paper_id, question_id, topic_id, setter_id, marks, position_index
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`
      );
      selected.forEach((q, idx) => {
        qStmt.run(crypto.randomUUID(), generatedPaperId, q.id, q.topic_id, q.setter_id, q.marks, idx + 1);
      });
    });

    this.audit.record({
      actorUserId: params.actorUserId,
      actorRole: params.actorRole,
      examId: exam.id,
      action: 'admin.paper.generated_from_bank',
      result: 'success',
      metadata: {
        generatedPaperId,
        paperVersionId: uploaded.paperVersionId,
        totalQuestions: report.totalQuestions,
        totalMarks: report.totalMarks,
        distinctSetters: report.distinctSetters,
        maxQuestionsByAnySetter: report.maxQuestionsByAnySetter,
      },
    });

    return {
      generatedPaperId,
      paperVersionId: uploaded.paperVersionId,
      versionNumber: uploaded.versionNumber,
      plaintextSha256: uploaded.plaintextSha256,
      validationReport: report,
    };
  }

  private select90QuestionsConstrained(
    topicIds: string[],
    byTopic: Map<string, ApprovedQuestionRow[]>
  ): ApprovedQuestionRow[] {
    for (let attempt = 0; attempt < 40; attempt++) {
      const orderedTopics = csprngShuffle(topicIds);
      const setterCounts = new Map<string, number>();
      const pickedByTopic = new Map<string, ApprovedQuestionRow[]>();
      const pickedIds = new Set<string>();

      for (const tid of orderedTopics) {
        const candidates = csprngShuffle(byTopic.get(tid) ?? []);
        const picked: ApprovedQuestionRow[] = [];

        // Greedy balanced pick preferring setters with lower usage (< 6)
        const remaining = [...candidates];
        while (picked.length < PAPER_QUESTIONS_PER_TOPIC && remaining.length > 0) {
          remaining.sort(
            (a, b) => (setterCounts.get(a.setter_id) ?? 0) - (setterCounts.get(b.setter_id) ?? 0)
          );
          const candidate = remaining.shift()!;
          const used = setterCounts.get(candidate.setter_id) ?? 0;
          if (used >= PAPER_MAX_QUESTIONS_PER_SETTER || pickedIds.has(candidate.id)) {
            continue;
          }
          picked.push(candidate);
          pickedIds.add(candidate.id);
          setterCounts.set(candidate.setter_id, used + 1);
        }

        // Swap-repair if topic has < 9 because candidate setters hit cap 6
        let repairGuard = 0;
        while (picked.length < PAPER_QUESTIONS_PER_TOPIC && repairGuard < 200) {
          repairGuard++;
          const missingCandidate = candidates.find(
            (c) => !pickedIds.has(c.id) && (setterCounts.get(c.setter_id) ?? 0) >= PAPER_MAX_QUESTIONS_PER_SETTER
          );
          if (!missingCandidate) break;

          let swapped = false;
          for (const [prevTid, prevList] of pickedByTopic.entries()) {
            const swapOutIdx = prevList.findIndex((p) => p.setter_id === missingCandidate.setter_id);
            if (swapOutIdx === -1) continue;

            const prevPool = byTopic.get(prevTid) ?? [];
            const replacement = prevPool.find(
              (alt) =>
                !pickedIds.has(alt.id) &&
                alt.setter_id !== missingCandidate.setter_id &&
                (setterCounts.get(alt.setter_id) ?? 0) < PAPER_MAX_QUESTIONS_PER_SETTER
            );
            if (!replacement) continue;

            const removed = prevList[swapOutIdx]!;
            prevList[swapOutIdx] = replacement;
            pickedIds.delete(removed.id);
            pickedIds.add(replacement.id);
            setterCounts.set(replacement.setter_id, (setterCounts.get(replacement.setter_id) ?? 0) + 1);
            // removed.setter_id count drops by 1 and is immediately used by missingCandidate (+1) -> net unchanged at 6!
            picked.push(missingCandidate);
            pickedIds.add(missingCandidate.id);
            swapped = true;
            break;
          }
          if (!swapped) break;
        }

        pickedByTopic.set(tid, picked);
      }

      const combined: ApprovedQuestionRow[] = [];
      for (const tid of topicIds) {
        combined.push(...(pickedByTopic.get(tid) ?? []));
      }

      const check = this.validateSelectedQuestions(combined, topicIds);
      if (check.valid) {
        return combined;
      }
    }

    throw Object.assign(
      new Error(
        `Cannot generate a valid 90-question paper satisfying 9/topic and <=${PAPER_MAX_QUESTIONS_PER_SETTER} questions per setter from the current approved bank.`
      ),
      { statusCode: 400 }
    );
  }

  validateSelectedQuestions(selected: ApprovedQuestionRow[], expectedTopicIds: string[]) {
    const failures: string[] = [];
    const seenIds = new Set<string>();
    const perTopic: Record<string, number> = {};
    const perSetter: Record<string, number> = {};

    for (const tid of expectedTopicIds) perTopic[tid] = 0;

    let totalMarks = 0;
    for (const q of selected) {
      if (q.approval_status !== 'approved') {
        failures.push(`Unapproved question included: ${q.id}`);
      }
      if (q.marks !== PAPER_MARKS_PER_QUESTION) {
        failures.push(`Question ${q.id} marks=${q.marks}, expected ${PAPER_MARKS_PER_QUESTION}`);
      }
      if (seenIds.has(q.id)) {
        failures.push(`Duplicate question included: ${q.id}`);
      }
      seenIds.add(q.id);
      totalMarks += q.marks;
      perTopic[q.topic_id] = (perTopic[q.topic_id] ?? 0) + 1;
      perSetter[q.setter_id] = (perSetter[q.setter_id] ?? 0) + 1;
    }

    if (selected.length !== PAPER_TOTAL_QUESTIONS) {
      failures.push(`Total questions ${selected.length} != ${PAPER_TOTAL_QUESTIONS}`);
    }
    if (totalMarks !== PAPER_TOTAL_QUESTIONS) {
      failures.push(`Total marks ${totalMarks} != ${PAPER_TOTAL_QUESTIONS}`);
    }
    if (expectedTopicIds.length !== MAX_TOPICS) {
      failures.push(`Topic count ${expectedTopicIds.length} != ${MAX_TOPICS}`);
    }
    for (const tid of expectedTopicIds) {
      if (perTopic[tid] !== PAPER_QUESTIONS_PER_TOPIC) {
        failures.push(`Topic ${tid} has ${perTopic[tid]} questions != ${PAPER_QUESTIONS_PER_TOPIC}`);
      }
    }
    let maxSetter = 0;
    for (const [sid, count] of Object.entries(perSetter)) {
      if (count > maxSetter) maxSetter = count;
      if (count > PAPER_MAX_QUESTIONS_PER_SETTER) {
        failures.push(`Setter ${sid} contributed ${count} > max ${PAPER_MAX_QUESTIONS_PER_SETTER}`);
      }
    }
    const distinctSetters = Object.keys(perSetter).length;
    if (distinctSetters < PAPER_MIN_DISTINCT_SETTERS) {
      failures.push(`Distinct setters ${distinctSetters} < minimum ${PAPER_MIN_DISTINCT_SETTERS}`);
    }

    return {
      valid: failures.length === 0,
      totalQuestions: selected.length,
      totalMarks,
      distinctTopics: Object.keys(perTopic).length,
      questionsPerTopic: perTopic,
      distinctSetters,
      maxQuestionsByAnySetter: maxSetter,
      questionsPerSetter: perSetter,
      failures,
    };
  }

  getGeneratedPaperReport(examId: string): PaperValidationReport | null {
    const row = this.db
      .prepare(
        `SELECT validation_report_json
         FROM generated_papers
         WHERE exam_id = ?
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(examId) as { validation_report_json: string } | undefined;
    if (!row) return null;
    return JSON.parse(row.validation_report_json) as PaperValidationReport;
  }

  revealCorrectAnswerForGrading(questionId: string, actorUserId: string, actorRole: string): AnswerOption {
    if (actorRole !== 'admin') {
      throw Object.assign(new Error('Only authorized grading/admin workflow may decrypt answer keys.'), {
        statusCode: 403,
      });
    }
    const row = this.db
      .prepare('SELECT correct_answer_enc FROM question_bank WHERE id = ?')
      .get(questionId) as { correct_answer_enc: string } | undefined;
    if (!row) {
      throw Object.assign(new Error('Question not found.'), { statusCode: 404 });
    }
    this.audit.record({
      actorUserId,
      actorRole,
      action: 'admin.question.answer_key_decrypted',
      result: 'success',
      metadata: { questionId },
    });
    return decryptStringAtRest(row.correct_answer_enc, this.config.paperKek) as AnswerOption;
  }
}
