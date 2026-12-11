import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import {
  decryptStringAtRest,
  encryptStringAtRest,
  generateOpaqueToken,
  generateTotpSetup,
  hashPassword,
  sha256Hex,
  verifyPassword,
  verifyTotpCode,
} from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { OtpService } from '../otp/otpService.js';
import { normalizePhoneE164 } from '../otp/smsProvider.js';

export type UserRole = 'student' | 'conductor' | 'trustee' | 'admin' | 'setter';

export interface UserRow {
  id: string;
  role: UserRole;
  username: string;
  full_name: string;
  email?: string | null;
  phone_e164: string;
  phone_verified: number;
  password_hash: string;
  password_setup_required?: number;
  mfa_secret_enc: string | null;
  mfa_enabled: number;
  centre_id: string | null;
  status: 'active' | 'suspended' | 'locked';
  failed_login_attempts: number;
  locked_until: string | null;
}

export interface IssuedSession {
  rawSessionToken: string;
  sessionId: string;
  csrfSecret: string;
  expiresAt: string;
}

const MAX_FAILED_LOGINS = 5;
const LOCKOUT_MINUTES = 15;
const SESSION_TTL_HOURS = 4;

export class AuthService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly otpService: OtpService,
    private readonly audit: AuditService
  ) {}

  private findUserForRoleLogin(identifier: string, role: UserRole): UserRow | undefined {
    const trimmed = identifier.trim();
    // Try direct username first, then normalized phone, then student registration number
    const byUsername = this.db
      .prepare('SELECT * FROM users WHERE username = ? AND role = ?')
      .get(trimmed, role) as UserRow | undefined;
    if (byUsername) return byUsername;

    try {
      const normalized = normalizePhoneE164(trimmed, this.config.smsDefaultCountryCode);
      const byPhone = this.db
        .prepare('SELECT * FROM users WHERE phone_e164 = ? AND role = ?')
        .get(normalized, role) as UserRow | undefined;
      if (byPhone) return byPhone;
    } catch {
      // Not a phone number
    }

    if (role === 'student') {
      const byReg = this.db
        .prepare(
          `SELECT u.* FROM users u
           JOIN student_profiles sp ON sp.user_id = u.id
           WHERE sp.registration_number = ? AND u.role = 'student'`
        )
        .get(trimmed) as UserRow | undefined;
      if (byReg) return byReg;
    }

    return undefined;
  }

  private async verifyCredentials(
    identifier: string,
    password: string,
    expectedRole: UserRole,
    ipAddress: string
  ): Promise<UserRow> {
    const user = this.findUserForRoleLogin(identifier, expectedRole);
    if (!user) {
      this.audit.record({
        actorRole: expectedRole,
        action: 'auth.login',
        result: 'failure',
        metadata: { reason: 'unknown_account', expectedRole, ip: ipAddress },
      });
      throw Object.assign(new Error('Invalid credentials.'), { statusCode: 401 });
    }

    const now = new Date();
    const nowIso = now.toISOString();

    if (user.status === 'suspended') {
      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        centreId: user.centre_id,
        action: 'auth.login',
        result: 'denied',
        metadata: { reason: 'account_suspended', ip: ipAddress },
      });
      throw Object.assign(new Error('Account is suspended. Contact administrator.'), { statusCode: 403 });
    }

    if (user.locked_until && user.locked_until > nowIso) {
      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        centreId: user.centre_id,
        action: 'auth.login',
        result: 'denied',
        metadata: { reason: 'account_locked', lockedUntil: user.locked_until, ip: ipAddress },
      });
      throw Object.assign(new Error('Account temporarily locked due to repeated failed attempts.'), {
        statusCode: 423,
      });
    }

    if (user.password_setup_required === 1 || user.password_hash === '!PENDING_SETUP!') {
      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        centreId: user.centre_id,
        action: 'auth.login',
        result: 'denied',
        metadata: { reason: 'password_setup_required', ip: ipAddress },
      });
      throw Object.assign(
        new Error('First-time password setup required. Please complete password setup first.'),
        { statusCode: 403 }
      );
    }

    const passwordOk = await verifyPassword(user.password_hash, password);
    if (!passwordOk) {
      const nextAttempts = user.failed_login_attempts + 1;
      const shouldLock = nextAttempts >= MAX_FAILED_LOGINS;
      const lockedUntil = shouldLock
        ? new Date(now.getTime() + LOCKOUT_MINUTES * 60 * 1000).toISOString()
        : null;

      this.db
        .prepare(
          `UPDATE users
           SET failed_login_attempts = ?, locked_until = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(nextAttempts, lockedUntil, nowIso, user.id);

      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        centreId: user.centre_id,
        action: shouldLock ? 'auth.lockout' : 'auth.login',
        result: 'failure',
        metadata: { reason: 'invalid_password', failedAttempts: nextAttempts, ip: ipAddress },
      });

      throw Object.assign(
        new Error(
          shouldLock
            ? 'Account temporarily locked due to repeated failed attempts.'
            : 'Invalid credentials.'
        ),
        { statusCode: shouldLock ? 423 : 401 }
      );
    }

    // Reset failed login counter
    this.db
      .prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?')
      .run(nowIso, user.id);

    return user;
  }

  private createSession(params: {
    user: UserRow;
    otpVerified: boolean;
    mfaVerified: boolean;
    ipAddress: string;
    userAgent: string;
    revokeExistingForUser?: boolean;
  }): IssuedSession {
    const rawSessionToken = generateOpaqueToken(32);
    const tokenHash = sha256Hex(rawSessionToken);
    const sessionId = crypto.randomUUID();
    const csrfSecret = generateOpaqueToken(24);
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt = new Date(now.getTime() + SESSION_TTL_HOURS * 60 * 60 * 1000).toISOString();

    runInTransaction(this.db, () => {
      if (params.revokeExistingForUser) {
        this.db
          .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
          .run(nowIso, params.user.id);
      }

      this.db
        .prepare(
          `INSERT INTO sessions (
            id, token_hash, user_id, role, centre_id, csrf_secret,
            otp_verified, mfa_verified, expires_at, revoked_at, ip_address, user_agent, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`
        )
        .run(
          sessionId,
          tokenHash,
          params.user.id,
          params.user.role,
          params.user.centre_id,
          csrfSecret,
          params.otpVerified ? 1 : 0,
          params.mfaVerified ? 1 : 0,
          expiresAt,
          params.ipAddress,
          params.userAgent.slice(0, 256),
          nowIso
        );
    });

    return { rawSessionToken, sessionId, csrfSecret, expiresAt };
  }

  async loginStudentStep1(params: {
    identifier: string;
    password: string;
    ipAddress: string;
    userAgent: string;
  }) {
    const user = await this.verifyCredentials(params.identifier, params.password, 'student', params.ipAddress);

    if (!user.phone_verified) {
      throw Object.assign(new Error('Student mobile number is not verified.'), { statusCode: 403 });
    }

    const challenge = await this.otpService.issueChallenge({
      userId: user.id,
      actorRole: 'student',
      phoneE164: user.phone_e164,
      purpose: 'login',
      requestIp: params.ipAddress,
    });

    // Issue pre-OTP restricted session (cannot access exam/paper until OTP verified)
    const session = this.createSession({
      user,
      otpVerified: false,
      mfaVerified: false,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      revokeExistingForUser: true,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: 'student',
      centreId: user.centre_id,
      action: 'student.login.password_verified',
      result: 'success',
      metadata: { challengeId: challenge.challengeId, ip: params.ipAddress },
    });

    return {
      stage: 'otp_required' as const,
      challengeId: challenge.challengeId,
      expiresAt: challenge.expiresAt,
      resendAvailableAt: challenge.resendAvailableAt,
      maskedPhone: maskPhone(user.phone_e164),
      delivery: challenge.delivery,
      session,
    };
  }

  verifyStudentLoginOtp(params: {
    userId: string;
    currentSessionId: string;
    challengeId: string;
    otpCode: string;
    ipAddress: string;
    userAgent: string;
  }): IssuedSession {
    const user = this.db
      .prepare("SELECT * FROM users WHERE id = ? AND role = 'student' AND status = 'active'")
      .get(params.userId) as UserRow | undefined;

    if (!user) {
      throw Object.assign(new Error('Student account not found or inactive.'), { statusCode: 403 });
    }

    this.otpService.verifyChallenge({
      challengeId: params.challengeId,
      userId: user.id,
      actorRole: 'student',
      purpose: 'login',
      otpCode: params.otpCode,
    });

    // Regenerate session ID to prevent session fixation and enforce single concurrent student session
    const newSession = this.createSession({
      user,
      otpVerified: true,
      mfaVerified: false,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      revokeExistingForUser: true,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: 'student',
      centreId: user.centre_id,
      action: 'student.login.completed',
      result: 'success',
      metadata: { sessionId: newSession.sessionId, previousSessionId: params.currentSessionId },
    });

    return newSession;
  }

  async resendLoginOtp(params: { userId: string; role: UserRole; ipAddress: string }) {
    const user = this.db
      .prepare("SELECT * FROM users WHERE id = ? AND role = ? AND status = 'active'")
      .get(params.userId, params.role) as UserRow | undefined;
    if (!user) {
      throw Object.assign(new Error('Account not found or inactive.'), { statusCode: 403 });
    }
    const challenge = await this.otpService.issueChallenge({
      userId: user.id,
      actorRole: user.role,
      phoneE164: user.phone_e164,
      purpose: 'login',
      requestIp: params.ipAddress,
    });
    return {
      challengeId: challenge.challengeId,
      expiresAt: challenge.expiresAt,
      resendAvailableAt: challenge.resendAvailableAt,
      maskedPhone: maskPhone(user.phone_e164),
      delivery: challenge.delivery,
    };
  }

  async loginConductor(params: {
    identifier: string;
    password: string;
    ipAddress: string;
    userAgent: string;
  }) {
    const user = await this.verifyCredentials(params.identifier, params.password, 'conductor', params.ipAddress);
    if (!user.centre_id) {
      throw Object.assign(new Error('Conductor is not assigned to any examination centre.'), {
        statusCode: 403,
      });
    }

    const session = this.createSession({
      user,
      otpVerified: false,
      mfaVerified: false,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      revokeExistingForUser: false,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: 'conductor',
      centreId: user.centre_id,
      action: 'conductor.login.completed',
      result: 'success',
      metadata: { sessionId: session.sessionId, ip: params.ipAddress },
    });

    return { user, session };
  }

  async loginSetter(params: {
    identifier: string;
    password: string;
    ipAddress: string;
    userAgent: string;
  }) {
    const user = await this.verifyCredentials(params.identifier, params.password, 'setter', params.ipAddress);
    const setter = this.db
      .prepare('SELECT id, setter_code, subject_specialty, max_submissions, status FROM question_setters WHERE user_id = ?')
      .get(user.id) as
      | { id: string; setter_code: string; subject_specialty: string; max_submissions: number; status: string }
      | undefined;

    if (!setter || setter.status !== 'active') {
      this.audit.record({
        actorUserId: user.id,
        actorRole: 'setter',
        action: 'setter.login',
        result: 'denied',
        metadata: { reason: 'setter_suspended_or_missing', ip: params.ipAddress },
      });
      throw Object.assign(new Error('Setter account is not active.'), { statusCode: 403 });
    }

    const session = this.createSession({
      user,
      otpVerified: false,
      mfaVerified: false,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      revokeExistingForUser: false,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: 'setter',
      action: 'setter.login.completed',
      result: 'success',
      metadata: { sessionId: session.sessionId, setterId: setter.id, ip: params.ipAddress },
    });

    return { user, setter, session };
  }

  async loginPrivilegedRole(params: {
    role: 'trustee' | 'admin';
    identifier: string;
    password: string;
    totpCode?: string;
    ipAddress: string;
    userAgent: string;
  }) {
    const user = await this.verifyCredentials(params.identifier, params.password, params.role, params.ipAddress);

    if (user.role === 'trustee') {
      const trustee = this.db
        .prepare('SELECT id, slot_number, status FROM trustees WHERE user_id = ?')
        .get(user.id) as { id: string; slot_number: number; status: string } | undefined;
      if (!trustee || trustee.status !== 'active') {
        this.audit.record({
          actorUserId: user.id,
          actorRole: 'trustee',
          action: 'trustee.login',
          result: 'denied',
          metadata: { reason: 'trustee_suspended_or_unregistered' },
        });
        throw Object.assign(new Error('Trustee authorization is suspended or inactive.'), { statusCode: 403 });
      }
    }

    if (user.mfa_enabled === 1) {
      if (!params.totpCode) {
        // Issue pre-MFA session so user can complete MFA (TOTP or OTP) cleanly
        const preSession = this.createSession({
          user,
          otpVerified: false,
          mfaVerified: false,
          ipAddress: params.ipAddress,
          userAgent: params.userAgent,
        });
        return {
          stage: 'mfa_required' as const,
          user,
          session: preSession,
        };
      }

      if (!user.mfa_secret_enc) {
        throw Object.assign(new Error('MFA secret missing on privileged account.'), { statusCode: 500 });
      }
      const secret = decryptStringAtRest(user.mfa_secret_enc, this.config.mfaEncKey);
      if (!verifyTotpCode(secret, params.totpCode)) {
        this.audit.record({
          actorUserId: user.id,
          actorRole: user.role,
          action: `${user.role}.login.mfa`,
          result: 'failure',
          metadata: { reason: 'invalid_totp', ip: params.ipAddress },
        });
        throw Object.assign(new Error('Invalid authenticator MFA code.'), { statusCode: 401 });
      }
    }

    const session = this.createSession({
      user,
      otpVerified: true,
      mfaVerified: user.mfa_enabled === 1,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: user.role,
      action: `${user.role}.login.completed`,
      result: 'success',
      metadata: { sessionId: session.sessionId, mfaVerified: user.mfa_enabled === 1, ip: params.ipAddress },
    });

    return {
      stage: 'authenticated' as const,
      user,
      session,
    };
  }

  verifyPrivilegedMfa(params: {
    userId: string;
    role: 'trustee' | 'admin';
    totpCode: string;
    ipAddress: string;
    userAgent: string;
  }): IssuedSession {
    const user = this.db
      .prepare("SELECT * FROM users WHERE id = ? AND role = ? AND status = 'active'")
      .get(params.userId, params.role) as UserRow | undefined;
    if (!user || !user.mfa_secret_enc) {
      throw Object.assign(new Error('Account not eligible for MFA verification.'), { statusCode: 403 });
    }
    const secret = decryptStringAtRest(user.mfa_secret_enc, this.config.mfaEncKey);
    if (!verifyTotpCode(secret, params.totpCode)) {
      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        action: `${user.role}.login.mfa`,
        result: 'failure',
        metadata: { reason: 'invalid_totp', ip: params.ipAddress },
      });
      throw Object.assign(new Error('Invalid authenticator MFA code.'), { statusCode: 401 });
    }

    const newSession = this.createSession({
      user,
      otpVerified: true,
      mfaVerified: true,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      revokeExistingForUser: true,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: user.role,
      action: `${user.role}.login.completed`,
      result: 'success',
      metadata: { sessionId: newSession.sessionId, mfaVerified: true, ip: params.ipAddress },
    });

    return newSession;
  }

  revokeSession(sessionId: string, userId: string, role: string): void {
    const nowIso = new Date().toISOString();
    this.db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?').run(nowIso, sessionId);
    this.audit.record({
      actorUserId: userId,
      actorRole: role,
      action: 'auth.logout',
      result: 'success',
      metadata: { sessionId },
    });
  }

  async registerStudent(params: {
    fullName: string;
    registrationNumber: string;
    phoneRaw: string;
    password: string;
    centreId: string;
    examId: string;
    createdByUserId?: string;
    createdByRole?: string;
  }) {
    if (params.password.length < 10) {
      throw Object.assign(new Error('Password must be at least 10 characters long.'), { statusCode: 400 });
    }
    const phoneE164 = normalizePhoneE164(params.phoneRaw, this.config.smsDefaultCountryCode);
    const passwordHash = await hashPassword(params.password);
    const userId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    runInTransaction(this.db, () => {
      const centre = this.db.prepare('SELECT id FROM centres WHERE id = ?').get(params.centreId);
      if (!centre) {
        throw Object.assign(new Error('Assigned examination centre does not exist.'), { statusCode: 400 });
      }
      const exam = this.db.prepare('SELECT id FROM examinations WHERE id = ?').get(params.examId);
      if (!exam) {
        throw Object.assign(new Error('Assigned examination does not exist.'), { statusCode: 400 });
      }

      this.db
        .prepare(
          `INSERT INTO users (
            id, role, username, full_name, phone_e164, phone_verified,
            password_hash, mfa_secret_enc, mfa_enabled, centre_id, status,
            failed_login_attempts, locked_until, created_at, updated_at
          ) VALUES (?, 'student', ?, ?, ?, 1, ?, NULL, 0, ?, 'active', 0, NULL, ?, ?)`
        )
        .run(
          userId,
          params.registrationNumber.trim(),
          params.fullName.trim(),
          phoneE164,
          passwordHash,
          params.centreId,
          nowIso,
          nowIso
        );

      this.db
        .prepare(
          `INSERT INTO student_profiles (user_id, registration_number, centre_id, created_at)
           VALUES (?, ?, ?, ?)`
        )
        .run(userId, params.registrationNumber.trim(), params.centreId, nowIso);

      this.db
        .prepare(
          `INSERT INTO student_exam_assignments (
            id, student_user_id, exam_id, centre_id, attendance_status, created_at
          ) VALUES (?, ?, ?, ?, 'pending', ?)`
        )
        .run(crypto.randomUUID(), userId, params.examId, params.centreId, nowIso);

      this.audit.record({
        actorUserId: params.createdByUserId ?? userId,
        actorRole: params.createdByRole ?? 'student',
        examId: params.examId,
        centreId: params.centreId,
        action: 'student.registered',
        result: 'success',
        metadata: { studentUserId: userId, registrationNumber: params.registrationNumber.trim() },
      });
    });

    return {
      userId,
      registrationNumber: params.registrationNumber.trim(),
      phoneE164,
      centreId: params.centreId,
      examId: params.examId,
    };
  }

  provisionMfaForUser(userId: string, label: string): { base32Secret: string; otpauthUri: string } {
    const setup = generateTotpSetup(label);
    const enc = encryptStringAtRest(setup.base32Secret, this.config.mfaEncKey);
    this.db
      .prepare('UPDATE users SET mfa_secret_enc = ?, mfa_enabled = 1, updated_at = ? WHERE id = ?')
      .run(enc, new Date().toISOString(), userId);
    return setup;
  }

  private hashSetupToken(rawToken: string): string {
    return crypto.createHmac('sha256', this.config.otpHmacSecret).update(rawToken).digest('hex');
  }

  issuePasswordSetupToken(params: {
    userId: string;
    role: 'conductor' | 'trustee' | 'setter';
    ttlMinutes?: number;
    issuedBy: string;
  }): { setupCode: string; expiresAt: string; username: string; role: 'conductor' | 'trustee' | 'setter' } {
    const user = this.db
      .prepare("SELECT id, username, role, status FROM users WHERE id = ? AND role = ? AND status = 'active'")
      .get(params.userId, params.role) as
      | { id: string; username: string; role: 'conductor' | 'trustee' | 'setter'; status: string }
      | undefined;

    if (!user) {
      throw Object.assign(new Error(`Active ${params.role} account not found.`), { statusCode: 404 });
    }

    const ttlMinutes = Math.max(5, Math.min(10080, params.ttlMinutes ?? 1440));
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60 * 1000).toISOString();
    const setupCode = crypto.randomBytes(12).toString('base64url');
    const tokenHash = this.hashSetupToken(setupCode);

    runInTransaction(this.db, () => {
      this.db
        .prepare('UPDATE password_setup_tokens SET used_at = ? WHERE user_id = ? AND role = ? AND used_at IS NULL')
        .run(nowIso, user.id, params.role);

      this.db
        .prepare(
          `INSERT INTO password_setup_tokens (
            id, user_id, role, token_hash, expires_at, used_at, failed_attempts, max_attempts, issued_by, created_at
          ) VALUES (?, ?, ?, ?, ?, NULL, 0, 5, ?, ?)`
        )
        .run(crypto.randomUUID(), user.id, params.role, tokenHash, expiresAt, params.issuedBy, nowIso);

      this.audit.record({
        actorUserId: params.issuedBy,
        actorRole: 'admin',
        action: 'account.setup_token_issued',
        result: 'success',
        metadata: { targetUserId: user.id, targetRole: params.role, username: user.username, expiresAt },
      });
    });

    return { setupCode, expiresAt, username: user.username, role: params.role };
  }

  async completeFirstTimePasswordSetup(params: {
    role: 'conductor' | 'trustee' | 'setter';
    identifier: string;
    setupCode: string;
    newPassword: string;
    confirmPassword: string;
    ipAddress: string;
    now?: Date;
  }): Promise<{ username: string; role: 'conductor' | 'trustee' | 'setter' }> {
    if (params.newPassword !== params.confirmPassword) {
      throw Object.assign(new Error('Password and confirmation do not match.'), { statusCode: 400 });
    }
    if (params.newPassword.length < 10) {
      throw Object.assign(new Error('Password must be at least 10 characters long.'), { statusCode: 400 });
    }

    const trimmedId = params.identifier.trim();
    let user = this.db
      .prepare('SELECT * FROM users WHERE username = ? AND role = ?')
      .get(trimmedId, params.role) as UserRow | undefined;

    if (!user && params.role === 'setter') {
      user = this.db
        .prepare(
          `SELECT u.* FROM users u
           JOIN question_setters qs ON qs.user_id = u.id
           WHERE UPPER(qs.setter_code) = UPPER(?) AND u.role = 'setter'`
        )
        .get(trimmedId) as UserRow | undefined;
    }

    if (!user || user.status !== 'active') {
      this.audit.record({
        actorRole: params.role,
        action: `${params.role}.password_setup`,
        result: 'denied',
        metadata: { reason: 'unregistered_or_inactive_account', ip: params.ipAddress },
      });
      throw Object.assign(
        new Error(`Unauthorized: no active pre-registered ${params.role} account matches that ID.`),
        { statusCode: 403 }
      );
    }

    if (params.role === 'trustee') {
      const trustee = this.db
        .prepare('SELECT id, status FROM trustees WHERE user_id = ?')
        .get(user.id) as { id: string; status: string } | undefined;
      if (!trustee || trustee.status !== 'active') {
        throw Object.assign(new Error('Trustee authorization is suspended or unregistered.'), { statusCode: 403 });
      }
    }

    if (params.role === 'setter') {
      const setter = this.db
        .prepare('SELECT id, status FROM question_setters WHERE user_id = ?')
        .get(user.id) as { id: string; status: string } | undefined;
      if (!setter || setter.status !== 'active') {
        throw Object.assign(new Error('Question setter account is suspended or unregistered.'), { statusCode: 403 });
      }
    }

    const passwordHash = await hashPassword(params.newPassword);
    const nowIso = (params.now ?? new Date()).toISOString();
    const submittedHash = this.hashSetupToken(params.setupCode.trim());

    const txOutcome = runInTransaction(
      this.db,
      (): { ok: true } | { ok: false; statusCode: number; message: string } => {
        const tokenRow = this.db
          .prepare(
            `SELECT id, token_hash, expires_at, used_at, failed_attempts, max_attempts
             FROM password_setup_tokens
             WHERE user_id = ? AND role = ? AND used_at IS NULL
             ORDER BY created_at DESC LIMIT 1`
          )
          .get(user.id, params.role) as
          | {
              id: string;
              token_hash: string;
              expires_at: string;
              used_at: string | null;
              failed_attempts: number;
              max_attempts: number;
            }
          | undefined;

        if (!tokenRow) {
          this.audit.record({
            actorUserId: user.id,
            actorRole: params.role,
            action: `${params.role}.password_setup`,
            result: 'denied',
            metadata: { reason: 'no_active_setup_token', ip: params.ipAddress },
          });
          return {
            ok: false,
            statusCode: 401,
            message: 'No active setup code found for this account, or setup was already completed.',
          };
        }

        if (tokenRow.expires_at <= nowIso) {
          this.db.prepare('UPDATE password_setup_tokens SET used_at = ? WHERE id = ?').run(nowIso, tokenRow.id);
          this.audit.record({
            actorUserId: user.id,
            actorRole: params.role,
            action: `${params.role}.password_setup`,
            result: 'denied',
            metadata: { reason: 'setup_token_expired', ip: params.ipAddress },
          });
          return { ok: false, statusCode: 401, message: 'Setup code has expired. Request a new code.' };
        }

        if (tokenRow.failed_attempts >= tokenRow.max_attempts) {
          this.db.prepare('UPDATE password_setup_tokens SET used_at = ? WHERE id = ?').run(nowIso, tokenRow.id);
          return { ok: false, statusCode: 429, message: 'Maximum setup attempts exceeded.' };
        }

        const a = Buffer.from(submittedHash, 'hex');
        const b = Buffer.from(tokenRow.token_hash, 'hex');
        const match = a.length === b.length && crypto.timingSafeEqual(a, b);

        if (!match) {
          const nextAttempts = tokenRow.failed_attempts + 1;
          const exhausted = nextAttempts >= tokenRow.max_attempts;
          this.db
            .prepare('UPDATE password_setup_tokens SET failed_attempts = ?, used_at = ? WHERE id = ?')
            .run(nextAttempts, exhausted ? nowIso : null, tokenRow.id);

          this.audit.record({
            actorUserId: user.id,
            actorRole: params.role,
            action: `${params.role}.password_setup`,
            result: 'failure',
            metadata: { reason: 'invalid_setup_code', attempts: nextAttempts, ip: params.ipAddress },
          });

          return {
            ok: false,
            statusCode: exhausted ? 429 : 401,
            message: exhausted
              ? 'Maximum setup attempts exceeded. Request a new setup code.'
              : 'Invalid institution setup code.',
          };
        }

        this.db
          .prepare('UPDATE password_setup_tokens SET used_at = ? WHERE id = ?')
          .run(nowIso, tokenRow.id);

        this.db
          .prepare(
            `UPDATE users
             SET password_hash = ?, password_setup_required = 0,
                 failed_login_attempts = 0, locked_until = NULL, updated_at = ?
             WHERE id = ?`
          )
          .run(passwordHash, nowIso, user.id);

        this.db
          .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
          .run(nowIso, user.id);

        this.audit.record({
          actorUserId: user.id,
          actorRole: params.role,
          centreId: user.centre_id,
          action: `${params.role}.account_activated`,
          result: 'success',
          metadata: { username: user.username, ip: params.ipAddress },
        });

        return { ok: true };
      }
    );

    if (!txOutcome.ok) {
      throw Object.assign(new Error(txOutcome.message), { statusCode: txOutcome.statusCode });
    }

    return { username: user.username, role: params.role };
  }

  getAdminBootstrapStatus(): { initialSetupAvailable: boolean } {
    const adminCount = (
      this.db.prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'").get() as { cnt: number }
    ).cnt;
    const completedPolicy = this.db
      .prepare("SELECT key FROM system_policies WHERE key = 'admin_bootstrap_completed'")
      .get();
    return { initialSetupAvailable: adminCount === 0 && !completedPolicy };
  }

  async completeInitialAdminSetup(params: {
    adminId: string;
    email: string;
    phoneRaw?: string;
    bootstrapSecret: string;
    newPassword: string;
    confirmPassword: string;
    ipAddress: string;
  }) {
    if (params.newPassword !== params.confirmPassword) {
      throw Object.assign(new Error('Password and confirmation do not match.'), { statusCode: 400 });
    }
    if (params.newPassword.length < 10) {
      throw Object.assign(new Error('Password must be at least 10 characters long.'), { statusCode: 400 });
    }

    if (!this.config.adminBootstrapSecret) {
      this.audit.record({
        actorRole: 'admin',
        action: 'admin.initial_setup',
        result: 'denied',
        metadata: { reason: 'bootstrap_secret_not_configured', ip: params.ipAddress },
      });
      throw Object.assign(
        new Error('Initial administrator setup is disabled: server bootstrap secret is not configured.'),
        { statusCode: 403 }
      );
    }

    const submittedHash = Buffer.from(sha256Hex(params.bootstrapSecret.trim()), 'hex');
    const expectedHash = Buffer.from(sha256Hex(this.config.adminBootstrapSecret), 'hex');
    if (!crypto.timingSafeEqual(submittedHash, expectedHash)) {
      this.audit.record({
        actorRole: 'admin',
        action: 'admin.initial_setup',
        result: 'denied',
        metadata: { reason: 'invalid_bootstrap_secret', ip: params.ipAddress },
      });
      throw Object.assign(new Error('Invalid server bootstrap secret.'), { statusCode: 403 });
    }

    const passwordHash = await hashPassword(params.newPassword);
    const adminUserId = crypto.randomUUID();
    const phoneE164 = params.phoneRaw?.trim()
      ? normalizePhoneE164(params.phoneRaw, this.config.smsDefaultCountryCode)
      : `+9100000${crypto.randomInt(10000, 99999)}`;
    const totpSetup = generateTotpSetup(params.adminId.trim());
    const mfaEnc = encryptStringAtRest(totpSetup.base32Secret, this.config.mfaEncKey);
    const nowIso = new Date().toISOString();

    const txOutcome = runInTransaction(
      this.db,
      (): { ok: true } | { ok: false; statusCode: number; message: string } => {
        const { initialSetupAvailable } = this.getAdminBootstrapStatus();
        if (!initialSetupAvailable) {
          this.audit.record({
            actorRole: 'admin',
            action: 'admin.initial_setup',
            result: 'denied',
            metadata: { reason: 'admin_already_exists_permanently_disabled', ip: params.ipAddress },
          });
          return {
            ok: false,
            statusCode: 403,
            message: 'Initial administrator setup is permanently disabled because an administrator already exists.',
          };
        }

        this.db
          .prepare(
            `INSERT INTO users (
              id, role, username, full_name, email, phone_e164, phone_verified,
              password_hash, password_setup_required, mfa_secret_enc, mfa_enabled,
              centre_id, status, failed_login_attempts, locked_until, created_at, updated_at
            ) VALUES (?, 'admin', ?, ?, ?, ?, 1, ?, 0, ?, 1, NULL, 'active', 0, NULL, ?, ?)`
          )
          .run(
            adminUserId,
            params.adminId.trim(),
            params.adminId.trim(),
            params.email.trim().toLowerCase(),
            phoneE164,
            passwordHash,
            mfaEnc,
            nowIso,
            nowIso
          );

        this.db
          .prepare(
            `INSERT INTO system_policies (key, value_json, updated_by, updated_at)
             VALUES ('admin_bootstrap_completed', ?, ?, ?)`
          )
          .run(JSON.stringify({ completedAt: nowIso, adminUserId }), adminUserId, nowIso);

        this.audit.record({
          actorUserId: adminUserId,
          actorRole: 'admin',
          action: 'admin.account_activated',
          result: 'success',
          metadata: { username: params.adminId.trim(), email: params.email.trim().toLowerCase(), ip: params.ipAddress },
        });

        return { ok: true };
      }
    );

    if (!txOutcome.ok) {
      throw Object.assign(new Error(txOutcome.message), { statusCode: txOutcome.statusCode });
    }

    return {
      userId: adminUserId,
      adminId: params.adminId.trim(),
      email: params.email.trim().toLowerCase(),
      mfaSecret: totpSetup.base32Secret,
      otpauthUri: totpSetup.otpauthUri,
    };
  }

  async requestStudentPasswordReset(params: { identifier: string; ipAddress: string }) {
    const user = this.findUserForRoleLogin(params.identifier, 'student');
    if (!user || user.status === 'suspended') {
      this.audit.record({
        actorRole: 'student',
        action: 'student.password_reset_request',
        result: 'failure',
        metadata: { reason: 'unknown_or_suspended', ip: params.ipAddress },
      });
      throw Object.assign(new Error('No active student account matches that identifier.'), { statusCode: 404 });
    }

    const challenge = await this.otpService.issueChallenge({
      userId: user.id,
      actorRole: 'student',
      phoneE164: user.phone_e164,
      purpose: 'password_reset',
      requestIp: params.ipAddress,
    });

    this.audit.record({
      actorUserId: user.id,
      actorRole: 'student',
      centreId: user.centre_id,
      action: 'student.password_reset_otp_sent',
      result: 'success',
      metadata: { challengeId: challenge.challengeId, ip: params.ipAddress },
    });

    return {
      challengeId: challenge.challengeId,
      expiresAt: challenge.expiresAt,
      resendAvailableAt: challenge.resendAvailableAt,
      maskedPhone: maskPhone(user.phone_e164),
      delivery: challenge.delivery,
    };
  }

  async completeStudentPasswordReset(params: {
    identifier: string;
    challengeId: string;
    otpCode: string;
    newPassword: string;
    confirmPassword: string;
    ipAddress: string;
  }) {
    if (params.newPassword !== params.confirmPassword) {
      throw Object.assign(new Error('Password and confirmation do not match.'), { statusCode: 400 });
    }
    if (params.newPassword.length < 10) {
      throw Object.assign(new Error('Password must be at least 10 characters long.'), { statusCode: 400 });
    }

    const user = this.findUserForRoleLogin(params.identifier, 'student');
    if (!user || user.status === 'suspended') {
      throw Object.assign(new Error('Student account not found or suspended.'), { statusCode: 404 });
    }

    this.otpService.verifyChallenge({
      challengeId: params.challengeId,
      userId: user.id,
      actorRole: 'student',
      purpose: 'password_reset',
      otpCode: params.otpCode,
    });

    const passwordHash = await hashPassword(params.newPassword);
    const nowIso = new Date().toISOString();

    runInTransaction(this.db, () => {
      this.db
        .prepare(
          `UPDATE users
           SET password_hash = ?, password_setup_required = 0,
               failed_login_attempts = 0, locked_until = NULL, updated_at = ?
           WHERE id = ?`
        )
        .run(passwordHash, nowIso, user.id);
      this.db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(nowIso, user.id);

      this.audit.record({
        actorUserId: user.id,
        actorRole: 'student',
        centreId: user.centre_id,
        action: 'student.password_reset',
        result: 'success',
        metadata: { ip: params.ipAddress },
      });
    });

    return { reset: true, username: user.username };
  }

  async changeOwnPassword(params: {
    userId: string;
    currentSessionId: string;
    currentPassword: string;
    newPassword: string;
    confirmPassword: string;
    ipAddress: string;
  }) {
    if (params.newPassword !== params.confirmPassword) {
      throw Object.assign(new Error('Password and confirmation do not match.'), { statusCode: 400 });
    }
    if (params.newPassword.length < 10) {
      throw Object.assign(new Error('New password must be at least 10 characters long.'), { statusCode: 400 });
    }

    const user = this.db.prepare('SELECT * FROM users WHERE id = ?').get(params.userId) as UserRow | undefined;
    if (!user) {
      throw Object.assign(new Error('User not found.'), { statusCode: 404 });
    }

    const ok = await verifyPassword(user.password_hash, params.currentPassword);
    if (!ok) {
      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        action: 'auth.password_change',
        result: 'failure',
        metadata: { reason: 'invalid_current_password', ip: params.ipAddress },
      });
      throw Object.assign(new Error('Current password is incorrect.'), { statusCode: 401 });
    }

    const nextHash = await hashPassword(params.newPassword);
    const nowIso = new Date().toISOString();
    runInTransaction(this.db, () => {
      this.db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(nextHash, nowIso, user.id);
      this.db
        .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL')
        .run(nowIso, user.id, params.currentSessionId);
      this.audit.record({
        actorUserId: user.id,
        actorRole: user.role,
        centreId: user.centre_id,
        action: 'auth.password_changed',
        result: 'success',
        metadata: { ip: params.ipAddress },
      });
    });

    return { changed: true };
  }

  getUserProfile(userId: string) {
    const row = this.db
      .prepare(
        `SELECT u.id, u.role, u.username, u.full_name, u.email, u.phone_e164, u.phone_verified,
                u.mfa_enabled, u.centre_id, u.status, u.created_at, u.updated_at,
                c.code as centre_code, c.name as centre_name,
                sp.registration_number,
                qs.setter_code, qs.subject_specialty,
                t.slot_number as trustee_slot
         FROM users u
         LEFT JOIN centres c ON c.id = u.centre_id
         LEFT JOIN student_profiles sp ON sp.user_id = u.id
         LEFT JOIN question_setters qs ON qs.user_id = u.id
         LEFT JOIN trustees t ON t.user_id = u.id
         WHERE u.id = ?`
      )
      .get(userId) as
      | {
          id: string;
          role: UserRole;
          username: string;
          full_name: string;
          email: string | null;
          phone_e164: string;
          phone_verified: number;
          mfa_enabled: number;
          centre_id: string | null;
          status: string;
          created_at: string;
          updated_at: string;
          centre_code: string | null;
          centre_name: string | null;
          registration_number: string | null;
          setter_code: string | null;
          subject_specialty: string | null;
          trustee_slot: number | null;
        }
      | undefined;

    if (!row) {
      throw Object.assign(new Error('Profile not found.'), { statusCode: 404 });
    }

    return {
      userId: row.id,
      role: row.role,
      username: row.username,
      fullName: row.full_name,
      email: row.email,
      maskedPhone: maskPhone(row.phone_e164),
      phoneVerified: row.phone_verified === 1,
      mfaEnabled: row.mfa_enabled === 1,
      status: row.status,
      centre: row.centre_id ? { id: row.centre_id, code: row.centre_code, name: row.centre_name } : null,
      registrationNumber: row.registration_number,
      setterCode: row.setter_code,
      subjectSpecialty: row.subject_specialty,
      trusteeSlot: row.trustee_slot,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }
}

export function maskPhone(phoneE164: string): string {
  if (phoneE164.length <= 4) return '****';
  return `${phoneE164.slice(0, 3)}******${phoneE164.slice(-3)}`;
}
