import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import type { AppConfig } from './config/env.js';
import {
  createAuthMiddleware,
  clearSessionCookie,
  setSessionCookie,
} from './middleware/authMiddleware.js';
import { AdminService } from './modules/admin/adminService.js';
import { AuditService } from './modules/audit/auditService.js';
import { AuthService } from './modules/auth/authService.js';
import { ConductorService } from './modules/conductor/conductorService.js';
import { OtpService } from './modules/otp/otpService.js';
import { createSmsProvider, type ISmsProvider } from './modules/otp/smsProvider.js';
import { PaperService } from './modules/paper/paperService.js';
import { CentreManagementService } from './modules/centres/centreManagementService.js';
import { OfflineReleaseService } from './modules/offline/offlineReleaseService.js';
import { QuestionBankService } from './modules/questionBank/questionBankService.js';
import { LeakDetectionService } from './modules/security/leakDetectionService.js';
import { LockdownService } from './modules/security/lockdownService.js';
import { NotificationService } from './modules/security/notificationService.js';
import { StudentService } from './modules/student/studentService.js';
import { TrusteeService } from './modules/trustee/trusteeService.js';

export interface AppServices {
  db: DatabaseSync;
  config: AppConfig;
  audit: AuditService;
  smsProvider: ISmsProvider;
  otpService: OtpService;
  authService: AuthService;
  paperService: PaperService;
  trusteeService: TrusteeService;
  studentService: StudentService;
  conductorService: ConductorService;
  adminService: AdminService;
  notificationService: NotificationService;
  lockdownService: LockdownService;
  leakDetectionService: LeakDetectionService;
  centreManagementService: CentreManagementService;
  questionBankService: QuestionBankService;
  offlineReleaseService: OfflineReleaseService;
}

export interface CreateAppOptions {
  authRateLimitMax?: number;
  bulkBurstThreshold?: number;
}

function asyncHandler(fn: (req: Request, res: Response, next: NextFunction) => Promise<void> | void) {
  return (req: Request, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

export function buildServices(db: DatabaseSync, config: AppConfig, customSms?: ISmsProvider): AppServices {
  const audit = new AuditService(db);
  const smsProvider = customSms ?? createSmsProvider(config);
  const notificationService = new NotificationService(db, config, smsProvider);
  const lockdownService = new LockdownService(db, audit, notificationService);
  const leakDetectionService = new LeakDetectionService(lockdownService);
  const otpService = new OtpService(db, config, smsProvider, audit);
  const authService = new AuthService(db, config, otpService, audit);
  const paperService = new PaperService(db, config, audit);
  const trusteeService = new TrusteeService(db, config, audit);
  const studentService = new StudentService(db, config, trusteeService, paperService, audit);
  const conductorService = new ConductorService(db, trusteeService, audit);
  const adminService = new AdminService(db, config, authService, otpService, smsProvider, audit);
  const centreManagementService = new CentreManagementService(db, config, audit);
  const questionBankService = new QuestionBankService(db, config, audit, paperService);
  const offlineReleaseService = new OfflineReleaseService(
    db,
    config,
    audit,
    centreManagementService,
    trusteeService,
    paperService
  );

  paperService.attachLockdownService(lockdownService);
  trusteeService.attachLockdownService(lockdownService);
  offlineReleaseService.attachLockdownService(lockdownService);
  studentService.attachLeakDetection(leakDetectionService);
  conductorService.attachSecurityServices(leakDetectionService, lockdownService);

  return {
    db,
    config,
    audit,
    smsProvider,
    otpService,
    authService,
    paperService,
    trusteeService,
    studentService,
    conductorService,
    adminService,
    notificationService,
    lockdownService,
    leakDetectionService,
    centreManagementService,
    questionBankService,
    offlineReleaseService,
  };
}

export function createApp(services: AppServices, options: CreateAppOptions = {}) {
  const {
    db,
    config,
    audit,
    authService,
    paperService,
    trusteeService,
    studentService,
    conductorService,
    adminService,
    notificationService,
    lockdownService,
    leakDetectionService,
    centreManagementService,
    questionBankService,
    offlineReleaseService,
  } = services;
  const app = express();

  if (config.nodeEnv === 'production' || config.serveFrontend) {
    app.set('trust proxy', 1);
  }

  app.disable('x-powered-by');
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'", config.frontendOrigin],
          frameAncestors: ["'none'"],
        },
      },
      hsts: config.nodeEnv === 'production' ? { maxAge: 31536000, includeSubDomains: true } : false,
    })
  );
  app.use(
    cors({
      origin: config.frontendOrigin,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
      allowedHeaders: ['Content-Type', 'X-CSRF-Token', 'Authorization'],
    })
  );
  app.use(express.json({ limit: '256kb' }));
  app.use(cookieParser());

  const authLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: options.authRateLimitMax ?? 40,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many authentication requests. Please slow down.' },
  });

  const { requireAuth, requireCsrf, requireRole, requireOtpVerified, requireMfaVerified } =
    createAuthMiddleware(db, config, audit);

  // Public minimal health check
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      environment: config.nodeEnv,
      smsProvider: services.smsProvider.name,
      smsConfigured: services.smsProvider.isConfigured(),
    });
  });

  // Public registration catalog (non-sensitive centre names & scheduled exam titles only)
  app.get('/api/public/catalog', (_req, res) => {
    const centres = db.prepare('SELECT id, code, name, location FROM centres ORDER BY code ASC').all();
    const exams = db
      .prepare(
        `SELECT id, exam_code, title, subject_name, scheduled_start, scheduled_end, duration_minutes
         FROM examinations WHERE status IN ('scheduled', 'active') ORDER BY scheduled_start ASC`
      )
      .all();
    res.json({ centres, exams });
  });

  // ---------------------------------------------------------------------------
  // AUTHENTICATION PORTALS
  // ---------------------------------------------------------------------------
  app.post(
    '/api/auth/student/register',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          fullName: z.string().min(2).max(120),
          registrationNumber: z.string().min(3).max(40).regex(/^[A-Za-z0-9_-]+$/),
          phone: z.string().min(8).max(20),
          password: z.string().min(10).max(128),
          centreId: z.string().uuid(),
          examId: z.string().uuid(),
        })
        .parse(req.body);

      const created = await authService.registerStudent({
        fullName: body.fullName,
        registrationNumber: body.registrationNumber,
        phoneRaw: body.phone,
        password: body.password,
        centreId: body.centreId,
        examId: body.examId,
      });

      res.status(201).json({ message: 'Student registered successfully.', student: created });
    })
  );

  app.post(
    '/api/auth/student/login',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          identifier: z.string().min(3).max(60),
          password: z.string().min(1).max(128),
        })
        .parse(req.body);

      const result = await authService.loginStudentStep1({
        identifier: body.identifier,
        password: body.password,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });

      setSessionCookie(res, result.session.rawSessionToken, config);
      res.json({
        stage: result.stage,
        challengeId: result.challengeId,
        expiresAt: result.expiresAt,
        resendAvailableAt: result.resendAvailableAt,
        maskedPhone: result.maskedPhone,
        delivery: result.delivery,
        csrfToken: result.session.csrfSecret,
      });
    })
  );

  app.post(
    '/api/auth/student/verify-otp',
    authLimiter,
    requireAuth,
    requireRole('student'),
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          challengeId: z.string().uuid(),
          otpCode: z.string().regex(/^\d{6}$/),
        })
        .parse(req.body);

      const newSession = authService.verifyStudentLoginOtp({
        userId: req.auth!.userId,
        currentSessionId: req.auth!.sessionId,
        challengeId: body.challengeId,
        otpCode: body.otpCode,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });

      setSessionCookie(res, newSession.rawSessionToken, config);
      res.json({
        authenticated: true,
        role: 'student',
        csrfToken: newSession.csrfSecret,
      });
    })
  );

  app.post(
    '/api/auth/student/resend-otp',
    authLimiter,
    requireAuth,
    requireRole('student'),
    requireCsrf,
    asyncHandler(async (req, res) => {
      const challenge = await authService.resendLoginOtp({
        userId: req.auth!.userId,
        role: 'student',
        ipAddress: req.ip ?? 'unknown',
      });
      res.json(challenge);
    })
  );

  app.post(
    '/api/auth/conductor/login',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          identifier: z.string().min(2).max(60),
          password: z.string().min(1).max(128),
        })
        .parse(req.body);

      const { user, session } = await authService.loginConductor({
        identifier: body.identifier,
        password: body.password,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });

      setSessionCookie(res, session.rawSessionToken, config);
      res.json({
        authenticated: true,
        role: 'conductor',
        fullName: user.full_name,
        centreId: user.centre_id,
        csrfToken: session.csrfSecret,
      });
    })
  );

  app.post(
    '/api/auth/conductor/setup-password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          conductorId: z.string().min(2).max(60),
          setupCode: z.string().min(6).max(128),
          newPassword: z.string().min(10).max(128),
          confirmPassword: z.string().min(10).max(128),
        })
        .parse(req.body);

      const activated = await authService.completeFirstTimePasswordSetup({
        role: 'conductor',
        identifier: body.conductorId,
        setupCode: body.setupCode,
        newPassword: body.newPassword,
        confirmPassword: body.confirmPassword,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json({ activated: true, ...activated });
    })
  );

  app.post(
    '/api/auth/setter/login',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          identifier: z.string().min(2).max(60),
          password: z.string().min(1).max(128),
        })
        .parse(req.body);

      const result = await authService.loginSetter({
        identifier: body.identifier,
        password: body.password,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });

      setSessionCookie(res, result.session.rawSessionToken, config);
      res.json({
        role: 'setter',
        fullName: result.user.full_name,
        setterCode: result.setter.setter_code,
        csrfToken: result.session.csrfSecret,
      });
    })
  );

  app.post(
    '/api/auth/setter/setup-password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          setterId: z.string().min(2).max(60),
          setupCode: z.string().min(6).max(128),
          newPassword: z.string().min(10).max(128),
          confirmPassword: z.string().min(10).max(128),
        })
        .parse(req.body);

      const activated = await authService.completeFirstTimePasswordSetup({
        role: 'setter',
        identifier: body.setterId,
        setupCode: body.setupCode,
        newPassword: body.newPassword,
        confirmPassword: body.confirmPassword,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json({ activated: true, ...activated });
    })
  );

  app.post(
    '/api/auth/student/forgot-password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z.object({ identifier: z.string().min(3).max(60) }).parse(req.body);
      const challenge = await authService.requestStudentPasswordReset({
        identifier: body.identifier,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json(challenge);
    })
  );

  app.post(
    '/api/auth/student/reset-password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          identifier: z.string().min(3).max(60),
          challengeId: z.string().uuid(),
          otpCode: z.string().regex(/^\d{6}$/),
          newPassword: z.string().min(10).max(128),
          confirmPassword: z.string().min(10).max(128),
        })
        .parse(req.body);
      const outcome = await authService.completeStudentPasswordReset({
        identifier: body.identifier,
        challengeId: body.challengeId,
        otpCode: body.otpCode,
        newPassword: body.newPassword,
        confirmPassword: body.confirmPassword,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json(outcome);
    })
  );

  app.post(
    '/api/auth/trustee/login',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          identifier: z.string().min(2).max(60),
          password: z.string().min(1).max(128),
          totpCode: z.string().regex(/^\d{6}$/).optional(),
        })
        .parse(req.body);

      const result = await authService.loginPrivilegedRole({
        role: 'trustee',
        identifier: body.identifier,
        password: body.password,
        totpCode: body.totpCode,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });

      setSessionCookie(res, result.session.rawSessionToken, config);
      res.json({
        stage: result.stage,
        role: 'trustee',
        fullName: result.user.full_name,
        csrfToken: result.session.csrfSecret,
      });
    })
  );

  app.post(
    '/api/auth/trustee/verify-mfa',
    authLimiter,
    requireAuth,
    requireRole('trustee'),
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z.object({ totpCode: z.string().regex(/^\d{6}$/) }).parse(req.body);
      const newSession = authService.verifyPrivilegedMfa({
        userId: req.auth!.userId,
        role: 'trustee',
        totpCode: body.totpCode,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });
      setSessionCookie(res, newSession.rawSessionToken, config);
      res.json({ authenticated: true, role: 'trustee', csrfToken: newSession.csrfSecret });
    })
  );

  app.post(
    '/api/auth/trustee/setup-password',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          trusteeId: z.string().min(2).max(60),
          setupCode: z.string().min(6).max(128),
          newPassword: z.string().min(10).max(128),
          confirmPassword: z.string().min(10).max(128),
        })
        .parse(req.body);

      const activated = await authService.completeFirstTimePasswordSetup({
        role: 'trustee',
        identifier: body.trusteeId,
        setupCode: body.setupCode,
        newPassword: body.newPassword,
        confirmPassword: body.confirmPassword,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json({ activated: true, ...activated });
    })
  );

  app.post(
    '/api/auth/admin/login',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          identifier: z.string().min(2).max(60),
          password: z.string().min(1).max(128),
          totpCode: z.string().regex(/^\d{6}$/).optional(),
        })
        .parse(req.body);

      const result = await authService.loginPrivilegedRole({
        role: 'admin',
        identifier: body.identifier,
        password: body.password,
        totpCode: body.totpCode,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });

      setSessionCookie(res, result.session.rawSessionToken, config);
      res.json({
        stage: result.stage,
        role: 'admin',
        fullName: result.user.full_name,
        csrfToken: result.session.csrfSecret,
      });
    })
  );

  app.post(
    '/api/auth/admin/verify-mfa',
    authLimiter,
    requireAuth,
    requireRole('admin'),
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z.object({ totpCode: z.string().regex(/^\d{6}$/) }).parse(req.body);
      const newSession = authService.verifyPrivilegedMfa({
        userId: req.auth!.userId,
        role: 'admin',
        totpCode: body.totpCode,
        ipAddress: req.ip ?? 'unknown',
        userAgent: req.get('user-agent') ?? 'unknown',
      });
      setSessionCookie(res, newSession.rawSessionToken, config);
      res.json({ authenticated: true, role: 'admin', csrfToken: newSession.csrfSecret });
    })
  );

  app.get('/api/auth/admin/setup-status', (_req, res) => {
    res.json(authService.getAdminBootstrapStatus());
  });

  app.post(
    '/api/auth/admin/initial-setup',
    authLimiter,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          adminId: z.string().min(3).max(40).regex(/^[A-Za-z0-9._-]+$/),
          email: z.string().email().max(160),
          phone: z.string().min(8).max(20).optional(),
          bootstrapSecret: z.string().min(8).max(256),
          newPassword: z.string().min(10).max(128),
          confirmPassword: z.string().min(10).max(128),
        })
        .parse(req.body);

      const created = await authService.completeInitialAdminSetup({
        adminId: body.adminId,
        email: body.email,
        phoneRaw: body.phone,
        bootstrapSecret: body.bootstrapSecret,
        newPassword: body.newPassword,
        confirmPassword: body.confirmPassword,
        ipAddress: req.ip ?? 'unknown',
      });

      res.status(201).json({
        activated: true,
        adminId: created.adminId,
        email: created.email,
        mfaSecret: created.mfaSecret,
        otpauthUri: created.otpauthUri,
      });
    })
  );

  app.get('/api/auth/me', requireAuth, (req, res) => {
    res.json({
      userId: req.auth!.userId,
      role: req.auth!.role,
      username: req.auth!.username,
      fullName: req.auth!.fullName,
      centreId: req.auth!.centreId,
      otpVerified: req.auth!.otpVerified,
      mfaVerified: req.auth!.mfaVerified,
      mfaEnabled: req.auth!.mfaEnabled,
      csrfToken: req.auth!.csrfSecret,
    });
  });

  app.get('/api/auth/profile', requireAuth, (req, res) => {
    res.json(authService.getUserProfile(req.auth!.userId));
  });

  app.post(
    '/api/auth/change-password',
    requireAuth,
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          currentPassword: z.string().min(1).max(128),
          newPassword: z.string().min(10).max(128),
          confirmPassword: z.string().min(10).max(128),
        })
        .parse(req.body);
      const outcome = await authService.changeOwnPassword({
        userId: req.auth!.userId,
        currentSessionId: req.auth!.sessionId,
        currentPassword: body.currentPassword,
        newPassword: body.newPassword,
        confirmPassword: body.confirmPassword,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json(outcome);
    })
  );

  app.get('/api/notifications', requireAuth, (req, res) => {
    const role = req.auth!.role;
    if (role === 'admin') {
      res.json({ notifications: notificationService.listNotifications(40) });
      return;
    }
    if (role === 'trustee') {
      res.json({
        notifications: db
          .prepare(
            `SELECT * FROM security_notifications
             WHERE recipient_role IN ('trustee', 'all-active-trustees') OR recipient_ref = 'all-active-trustees'
             ORDER BY created_at DESC LIMIT 40`
          )
          .all(),
      });
      return;
    }
    if (role === 'conductor' && req.auth!.centreId) {
      const logs = db
        .prepare(
          `SELECT event_id as id, timestamp as created_at, action as summary, result, severity
           FROM (
             SELECT event_id, timestamp, action, result,
                    CASE WHEN result = 'denied' THEN 'HIGH' ELSE 'MEDIUM' END as severity
             FROM audit_logs
             WHERE centre_id = ? AND result IN ('denied', 'failure')
             ORDER BY id DESC LIMIT 20
           )`
        )
        .all(req.auth!.centreId);
      res.json({ notifications: logs });
      return;
    }
    res.json({ notifications: [] });
  });

  app.post('/api/notifications/:id/ack', requireAuth, requireRole('admin', 'trustee'), requireCsrf, (req, res) => {
    const id = z.string().uuid().parse(req.params.id);
    const nowIso = new Date().toISOString();
    db.prepare('UPDATE security_notifications SET acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ?').run(
      nowIso,
      id
    );
    res.json({ acknowledged: true, acknowledgedAt: nowIso });
  });

  app.post('/api/auth/logout', requireAuth, requireCsrf, (req, res) => {
    authService.revokeSession(req.auth!.sessionId, req.auth!.userId, req.auth!.role);
    clearSessionCookie(res, config);
    res.json({ loggedOut: true });
  });

  // ---------------------------------------------------------------------------
  // STUDENT PORTAL ROUTES
  // ---------------------------------------------------------------------------
  app.get(
    '/api/student/dashboard',
    requireAuth,
    requireRole('student'),
    requireOtpVerified,
    (req, res) => {
      res.json(studentService.getDashboard(req.auth!.userId, req.auth!.centreId, req.auth!.otpVerified));
    }
  );

  const bulkHits = new Map<string, number[]>();
  const bulkBurstThreshold = options.bulkBurstThreshold ?? 10;

  const detectBulkPaperAccess = asyncHandler(async (req, res, next) => {
    const key = req.auth?.userId ?? req.ip ?? 'anonymous';
    const nowMs = Date.now();
    const recent = (bulkHits.get(key) ?? []).filter((t) => nowMs - t <= 10_000);
    recent.push(nowMs);
    bulkHits.set(key, recent);
    if (recent.length >= bulkBurstThreshold) {
      await leakDetectionService.evaluateSignal({
        type: 'api.bulk_access_burst',
        examId: typeof req.params.examId === 'string' ? req.params.examId : null,
        actorUserId: req.auth?.userId ?? null,
        actorRole: req.auth?.role ?? null,
        sessionId: req.auth?.sessionId ?? null,
        ipAddress: req.ip ?? 'unknown',
        details: `Bulk paper/token API burst detected (${recent.length} requests in 10s).`,
      });
      res.status(429).json({ error: 'Suspicious bulk paper access blocked; security containment activated.' });
      return;
    }
    next();
  });

  app.post(
    '/api/student/exams/:examId/access-token',
    requireAuth,
    requireRole('student'),
    requireOtpVerified,
    requireCsrf,
    detectBulkPaperAccess,
    asyncHandler(async (req, res) => {
      const examId = z.string().uuid().parse(req.params.examId);
      const tokenResult = await studentService.issueExamAccessToken({
        studentUserId: req.auth!.userId,
        sessionId: req.auth!.sessionId,
        centreId: req.auth!.centreId,
        otpVerified: req.auth!.otpVerified,
        examId,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json(tokenResult);
    })
  );

  app.post(
    '/api/student/exams/:examId/paper',
    requireAuth,
    requireRole('student'),
    requireOtpVerified,
    requireCsrf,
    detectBulkPaperAccess,
    asyncHandler(async (req, res) => {
      const examId = z.string().uuid().parse(req.params.examId);
      const body = z.object({ accessToken: z.string().min(20) }).parse(req.body);
      const paper = await studentService.accessQuestionPaper({
        studentUserId: req.auth!.userId,
        sessionId: req.auth!.sessionId,
        centreId: req.auth!.centreId,
        otpVerified: req.auth!.otpVerified,
        examId,
        accessToken: body.accessToken,
        ipAddress: req.ip ?? 'unknown',
      });
      res.json(paper);
    })
  );

  app.put(
    '/api/student/exams/:examId/draft',
    requireAuth,
    requireRole('student'),
    requireOtpVerified,
    requireCsrf,
    (req, res) => {
      const examId = z.string().uuid().parse(req.params.examId);
      const body = z
        .object({
          answers: z.record(z.string().max(100), z.string().max(5000)),
          markedForReview: z.array(z.string().max(100)).max(200).optional(),
          currentQuestionIndex: z.number().int().min(0).max(500).optional(),
        })
        .parse(req.body);
      const saved = studentService.saveDraft({
        studentUserId: req.auth!.userId,
        centreId: req.auth!.centreId,
        otpVerified: req.auth!.otpVerified,
        examId,
        answers: body.answers,
        markedForReview: body.markedForReview,
        currentQuestionIndex: body.currentQuestionIndex,
      });
      res.json(saved);
    }
  );

  app.get(
    '/api/student/history',
    requireAuth,
    requireRole('student'),
    requireOtpVerified,
    (req, res) => {
      res.json({ history: studentService.getSubmissionHistory(req.auth!.userId) });
    }
  );

  app.post(
    '/api/student/exams/:examId/submit',
    requireAuth,
    requireRole('student'),
    requireOtpVerified,
    requireCsrf,
    (req, res) => {
      const examId = z.string().uuid().parse(req.params.examId);
      const body = z.object({ answers: z.record(z.string().max(100), z.string().max(5000)) }).parse(req.body);
      const submission = studentService.submitExamination({
        studentUserId: req.auth!.userId,
        centreId: req.auth!.centreId,
        otpVerified: req.auth!.otpVerified,
        examId,
        answers: body.answers,
      });
      res.status(201).json(submission);
    }
  );

  // ---------------------------------------------------------------------------
  // CONDUCTOR PORTAL ROUTES (STRICTLY METADATA ONLY - ZERO PAPER ACCESS)
  // ---------------------------------------------------------------------------
  app.get('/api/conductor/dashboard', requireAuth, requireRole('conductor'), (req, res) => {
    res.json(conductorService.getDashboard(req.auth!.userId, req.auth!.centreId));
  });

  app.post('/api/conductor/attendance', requireAuth, requireRole('conductor'), requireCsrf, (req, res) => {
    const body = z
      .object({
        assignmentId: z.string().uuid(),
        status: z.enum(['present', 'absent', 'flagged']),
      })
      .parse(req.body);

    const updated = conductorService.markAttendance({
      conductorUserId: req.auth!.userId,
      conductorCentreId: req.auth!.centreId,
      assignmentId: body.assignmentId,
      status: body.status,
    });
    res.json(updated);
  });

  app.post('/api/conductor/reports', requireAuth, requireRole('conductor'), requireCsrf, (req, res) => {
    const body = z
      .object({
        examId: z.string().uuid(),
        studentUserId: z.string().uuid().optional(),
        severity: z.enum(['low', 'medium', 'high', 'critical']),
        description: z.string().min(5).max(1000),
      })
      .parse(req.body);

    const report = conductorService.reportSuspiciousActivity({
      conductorUserId: req.auth!.userId,
      conductorCentreId: req.auth!.centreId,
      examId: body.examId,
      studentUserId: body.studentUserId,
      severity: body.severity,
      description: body.description,
    });
    res.status(201).json(report);
  });

  // ---------------------------------------------------------------------------
  // TRUSTEE PORTAL ROUTES (3-OF-5 THRESHOLD APPROVAL, METADATA + HASH ONLY)
  // ---------------------------------------------------------------------------
  app.get(
    '/api/trustee/dashboard',
    requireAuth,
    requireRole('trustee'),
    requireMfaVerified,
    (req, res) => {
      res.json(trusteeService.listRequestsForTrustee(req.auth!.userId));
    }
  );

  app.post(
    '/api/trustee/release-requests/:requestId/vote',
    requireAuth,
    requireRole('trustee'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const requestId = z.string().uuid().parse(req.params.requestId);
      const body = z
        .object({
          decision: z.enum(['approve', 'reject']),
          comment: z.string().max(300).optional(),
        })
        .parse(req.body);

      const outcome = trusteeService.castVote({
        releaseRequestId: requestId,
        trusteeUserId: req.auth!.userId,
        decision: body.decision,
        comment: body.comment,
      });
      res.json(outcome);
    }
  );

  app.post(
    '/api/trustee/incidents/:incidentId/recovery-vote',
    requireAuth,
    requireRole('trustee'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const incidentId = z.string().min(4).max(60).parse(req.params.incidentId);
      const body = z
        .object({
          decision: z.enum(['reauthorize', 'replace_compromised']),
          rationale: z.string().max(300).optional(),
        })
        .parse(req.body);

      const outcome = lockdownService.castRecoveryVote({
        incidentId,
        trusteeUserId: req.auth!.userId,
        decision: body.decision,
        rationale: body.rationale,
      });
      res.json(outcome);
    }
  );

  // ---------------------------------------------------------------------------
  // ADMINISTRATOR PORTAL ROUTES (NO PAPER READ/DECRYPT ACCESS)
  // ---------------------------------------------------------------------------
  app.get('/api/admin/dashboard', requireAuth, requireRole('admin'), requireMfaVerified, (_req, res) => {
    res.json(adminService.getDashboardOverview());
  });

  app.get('/api/admin/reports', requireAuth, requireRole('admin'), requireMfaVerified, (_req, res) => {
    res.json(adminService.getReportsSummary());
  });

  app.get('/api/admin/audit-logs', requireAuth, requireRole('admin'), requireMfaVerified, (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 50)));
    const logs = audit.listRecent(limit, 0);
    const verification = audit.verifyChain();
    res.json({ verification, logs });
  });

  app.post('/api/admin/centres', requireAuth, requireRole('admin'), requireMfaVerified, requireCsrf, (req, res) => {
    const body = z
      .object({
        code: z.string().min(2).max(20),
        name: z.string().min(2).max(120),
        location: z.string().min(2).max(160),
        connectivityMode: z.enum(['ONLINE', 'OFFLINE_CAPABLE']).optional(),
        assignedExamId: z.string().uuid().nullable().optional(),
      })
      .parse(req.body);
    res.status(201).json(
      centreManagementService.registerCentre({
        code: body.code,
        name: body.name,
        location: body.location,
        connectivityMode: body.connectivityMode,
        assignedExamId: body.assignedExamId ?? null,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      })
    );
  });

  app.get('/api/admin/centres', requireAuth, requireRole('admin'), requireMfaVerified, (req, res) => {
    const mode = req.query.connectivityMode as 'ONLINE' | 'OFFLINE_CAPABLE' | undefined;
    const status = req.query.status as 'active' | 'suspended' | undefined;
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const limit = req.query.limit ? Number(req.query.limit) : 100;
    const offset = req.query.offset ? Number(req.query.offset) : 0;
    res.json({
      summary: centreManagementService.getDeploymentSummary(),
      centres: centreManagementService.listCentres({ connectivityMode: mode, status, search, limit, offset }),
    });
  });

  app.post(
    '/api/admin/centres/batch',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          centres: z
            .array(
              z.object({
                code: z.string().min(2).max(20),
                name: z.string().min(2).max(120),
                location: z.string().min(2).max(160),
                connectivityMode: z.enum(['ONLINE', 'OFFLINE_CAPABLE']).optional(),
                assignedExamId: z.string().uuid().nullable().optional(),
              })
            )
            .min(1)
            .max(500),
        })
        .parse(req.body);
      const created = centreManagementService.registerCentresBatch({
        centres: body.centres,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.status(201).json({ count: created.length, summary: centreManagementService.getDeploymentSummary() });
    }
  );

  app.patch(
    '/api/admin/centres/:centreId/connectivity',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const centreId = z.string().uuid().parse(req.params.centreId);
      const body = z.object({ connectivityMode: z.enum(['ONLINE', 'OFFLINE_CAPABLE']) }).parse(req.body);
      centreManagementService.setCentreConnectivityMode({
        centreId,
        connectivityMode: body.connectivityMode,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ updated: true, summary: centreManagementService.getDeploymentSummary() });
    }
  );

  app.patch(
    '/api/admin/centres/:centreId/status',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const centreId = z.string().uuid().parse(req.params.centreId);
      const body = z.object({ status: z.enum(['active', 'suspended']) }).parse(req.body);
      centreManagementService.setCentreStatus({
        centreId,
        status: body.status,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ updated: true });
    }
  );

  app.patch(
    '/api/admin/centres/:centreId/exam',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const centreId = z.string().uuid().parse(req.params.centreId);
      const body = z.object({ examId: z.string().uuid().nullable() }).parse(req.body);
      centreManagementService.assignExamToCentre({
        centreId,
        examId: body.examId,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ updated: true });
    }
  );

  app.post(
    '/api/admin/centres/:centreId/credentials',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const centreId = z.string().uuid().parse(req.params.centreId);
      const body = z.object({ ttlHours: z.number().int().min(1).max(8760).optional() }).parse(req.body ?? {});
      const issued = centreManagementService.issueCentreCredential({
        centreId,
        ttlHours: body.ttlHours,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.status(201).json(issued);
    }
  );

  app.get('/api/admin/centre-credentials', requireAuth, requireRole('admin'), requireMfaVerified, (req, res) => {
    const centreId = typeof req.query.centreId === 'string' ? z.string().uuid().parse(req.query.centreId) : undefined;
    res.json({ credentials: centreManagementService.listCentreCredentials(centreId) });
  });

  app.post(
    '/api/admin/centre-credentials/:credentialId/revoke',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const credentialId = z.string().uuid().parse(req.params.credentialId);
      const body = z.object({ reason: z.string().min(3).max(200) }).parse(req.body);
      centreManagementService.revokeCentreCredential({
        credentialId,
        reason: body.reason,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ revoked: true });
    }
  );

  app.post('/api/admin/exams', requireAuth, requireRole('admin'), requireMfaVerified, requireCsrf, (req, res) => {
    const body = z
      .object({
        examCode: z.string().min(2).max(30),
        title: z.string().min(3).max(160),
        subjectName: z.string().min(2).max(120),
        scheduledStart: z.string().datetime(),
        scheduledEnd: z.string().datetime(),
        durationMinutes: z.number().int().min(5).max(480),
        rules: z.record(z.string(), z.unknown()).default({}),
      })
      .parse(req.body);
    res.status(201).json(adminService.createExamination({ ...body, actorUserId: req.auth!.userId }));
  });

  app.post(
    '/api/admin/conductors',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          username: z.string().min(3).max(40),
          fullName: z.string().min(2).max(120),
          phone: z.string().min(8).max(20),
          password: z.string().min(10).max(128).optional(),
          centreId: z.string().uuid(),
        })
        .parse(req.body);
      const created = await adminService.createConductor({
        username: body.username,
        fullName: body.fullName,
        phoneRaw: body.phone,
        password: body.password,
        centreId: body.centreId,
        actorUserId: req.auth!.userId,
      });
      res.status(201).json(created);
    })
  );

  app.post(
    '/api/admin/users/:userId/setup-code',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const targetUserId = z.string().uuid().parse(req.params.userId);
      const body = z
        .object({ ttlMinutes: z.number().int().min(5).max(10080).optional() })
        .parse(req.body ?? {});
      const issued = adminService.issueUserSetupCode({
        targetUserId,
        actorUserId: req.auth!.userId,
        ttlMinutes: body.ttlMinutes,
      });
      res.status(201).json(issued);
    }
  );

  app.post(
    '/api/admin/exam-centres',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          examId: z.string().uuid(),
          centreId: z.string().uuid(),
          conductorUserId: z.string().uuid(),
        })
        .parse(req.body);
      res.json(adminService.assignConductorToExamCentre({ ...body, actorUserId: req.auth!.userId }));
    }
  );

  app.post(
    '/api/admin/students',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          fullName: z.string().min(2).max(120),
          registrationNumber: z.string().min(3).max(40).regex(/^[A-Za-z0-9_-]+$/),
          phone: z.string().min(8).max(20),
          password: z.string().min(10).max(128),
          centreId: z.string().uuid(),
          examId: z.string().uuid(),
        })
        .parse(req.body);
      const created = await adminService.createStudent({
        fullName: body.fullName,
        registrationNumber: body.registrationNumber,
        phoneRaw: body.phone,
        password: body.password,
        centreId: body.centreId,
        examId: body.examId,
        actorUserId: req.auth!.userId,
      });
      res.status(201).json(created);
    })
  );

  app.post(
    '/api/admin/release-requests',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          examId: z.string().uuid(),
          sessionIdentifier: z.string().min(3).max(80),
          expiresInMinutes: z.number().int().min(15).max(1440).optional(),
        })
        .parse(req.body);
      const created = trusteeService.createReleaseRequest({
        examId: body.examId,
        sessionIdentifier: body.sessionIdentifier,
        expiresInMinutes: body.expiresInMinutes,
        actorUserId: req.auth!.userId,
        actorRole: 'admin',
      });
      res.status(201).json(created);
    }
  );

  app.patch(
    '/api/admin/trustees/:trusteeId/status',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const trusteeId = z.string().uuid().parse(req.params.trusteeId);
      const body = z.object({ status: z.enum(['active', 'suspended']) }).parse(req.body);
      res.json(adminService.setTrusteeStatus({ trusteeId, status: body.status, actorUserId: req.auth!.userId }));
    }
  );

  app.put(
    '/api/admin/policies/otp',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          ttlSeconds: z.number().int().min(60).max(900).optional(),
          maxAttempts: z.number().int().min(3).max(10).optional(),
          resendCooldownSeconds: z.number().int().min(10).max(300).optional(),
          maxSendsPer15Min: z.number().int().min(2).max(20).optional(),
        })
        .parse(req.body);
      res.json(adminService.updateOtpPolicy(body, req.auth!.userId));
    }
  );

  app.get('/api/admin/security/incidents', requireAuth, requireRole('admin'), requireMfaVerified, (_req, res) => {
    res.json({
      incidents: lockdownService.listIncidents(50),
      notifications: notificationService.listNotifications(50),
    });
  });

  app.post(
    '/api/admin/security/integrity-scan',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (_req, res) => {
      const results = paperService.verifyAllCurrentPapersIntegrity();
      res.json({ scanned: results.length, results });
    }
  );

  app.post(
    '/api/admin/security/detect-paper',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          query: z.string().min(4).max(50000),
          triggerLockdownOnMatch: z.boolean().optional(),
        })
        .parse(req.body);

      const detection = await paperService.detectLeakedOrTamperedPaper({
        query: body.query,
        triggerLockdownOnMatch: body.triggerLockdownOnMatch,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json(detection);
    })
  );

  app.post(
    '/api/admin/security/lockdown',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          examId: z.string().uuid(),
          reason: z.string().min(5).max(300),
        })
        .parse(req.body);

      const result = await lockdownService.handleDetectedEvent({
        severity: 'CRITICAL',
        examId: body.examId,
        actorUserId: req.auth!.userId,
        actorRole: 'admin',
        detectionRule: 'admin.manual_emergency_lockdown',
        riskScore: 100,
        reason: body.reason,
      });
      res.status(201).json(result);
    })
  );

  app.post(
    '/api/admin/security/incidents/:incidentId/investigate',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const incidentId = z.string().min(4).max(60).parse(req.params.incidentId);
      const body = z.object({ notes: z.string().min(5).max(1000) }).parse(req.body);
      res.json(
        lockdownService.beginInvestigation({
          incidentId,
          adminUserId: req.auth!.userId,
          notes: body.notes,
        })
      );
    }
  );

  app.post(
    '/api/admin/security/incidents/:incidentId/request-recovery',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const incidentId = z.string().min(4).max(60).parse(req.params.incidentId);
      const body = z.object({ outcomeSummary: z.string().min(5).max(1000) }).parse(req.body);
      res.json(
        lockdownService.submitRecoveryRequest({
          incidentId,
          adminUserId: req.auth!.userId,
          outcomeSummary: body.outcomeSummary,
        })
      );
    }
  );

  // ---------------------------------------------------------------------------
  // QUESTION SETTER PORTAL ROUTES (ISOLATED BY SETTER IDENTITY, NO SELF-APPROVAL)
  // ---------------------------------------------------------------------------
  app.get('/api/setter/profile', requireAuth, requireRole('setter'), (req, res) => {
    const data = questionBankService.listOwnSubmissions(req.auth!.userId);
    const topics = questionBankService.listTopics();
    res.json({ ...data, topics });
  });

  app.post('/api/setter/questions', requireAuth, requireRole('setter'), requireCsrf, (req, res) => {
    const body = z
      .object({
        topicId: z.string().uuid(),
        questionText: z.string().min(8).max(2000),
        optionA: z.string().min(1).max(500),
        optionB: z.string().min(1).max(500),
        optionC: z.string().min(1).max(500),
        optionD: z.string().min(1).max(500),
        correctAnswer: z.enum(['A', 'B', 'C', 'D']),
        difficulty: z.enum(['easy', 'medium', 'hard']),
        marks: z.number().int().optional(),
      })
      .parse(req.body);

    const created = questionBankService.submitQuestion({
      actorUserId: req.auth!.userId,
      ...body,
    });
    res.status(201).json(created);
  });

  app.put('/api/setter/questions/:questionId', requireAuth, requireRole('setter'), requireCsrf, (req, res) => {
    const questionId = z.string().uuid().parse(req.params.questionId);
    const body = z
      .object({
        questionText: z.string().min(8).max(2000),
        optionA: z.string().min(1).max(500),
        optionB: z.string().min(1).max(500),
        optionC: z.string().min(1).max(500),
        optionD: z.string().min(1).max(500),
        correctAnswer: z.enum(['A', 'B', 'C', 'D']),
        difficulty: z.enum(['easy', 'medium', 'hard']),
      })
      .parse(req.body);

    questionBankService.editOwnQuestion({
      actorUserId: req.auth!.userId,
      questionId,
      ...body,
    });
    res.json({ updated: true });
  });

  // ---------------------------------------------------------------------------
  // ADMIN QUESTION BANK, SETTER MANAGEMENT, PAPER GENERATION & OFFLINE RELEASE
  // ---------------------------------------------------------------------------
  app.get('/api/admin/question-bank/overview', requireAuth, requireRole('admin'), requireMfaVerified, (_req, res) => {
    res.json(questionBankService.getQuestionBankOverview());
  });

  app.put(
    '/api/admin/question-bank/policy',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          minApprovedBankTarget: z.number().int().min(90).max(10000),
          requireMinApprovedBankForGeneration: z.boolean(),
        })
        .parse(req.body);
      questionBankService.updateQuestionBankPolicy({
        ...body,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ updated: true });
    }
  );

  app.post('/api/admin/topics/init', requireAuth, requireRole('admin'), requireMfaVerified, requireCsrf, (req, res) => {
    const topics = questionBankService.ensureDefaultTenTopics(req.auth!.userId, req.auth!.role);
    res.status(201).json({ topics });
  });

  app.post('/api/admin/topics', requireAuth, requireRole('admin'), requireMfaVerified, requireCsrf, (req, res) => {
    const body = z
      .object({
        topicNumber: z.number().int().min(1).max(10),
        code: z.string().min(2).max(20),
        name: z.string().min(2).max(120),
      })
      .parse(req.body);
    res.status(201).json(
      questionBankService.createTopic({
        ...body,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      })
    );
  });

  app.get('/api/admin/setters', requireAuth, requireRole('admin'), requireMfaVerified, (_req, res) => {
    res.json({ setters: questionBankService.listSetters() });
  });

  app.post(
    '/api/admin/setters',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    asyncHandler(async (req, res) => {
      const body = z
        .object({
          username: z.string().min(3).max(40),
          fullName: z.string().min(2).max(120),
          email: z.string().email().optional(),
          phone: z.string().min(8).max(20),
          password: z.string().min(10).max(128).optional(),
          setterCode: z.string().min(3).max(30),
          subjectSpecialty: z.string().min(2).max(120),
        })
        .parse(req.body);
      const created = await questionBankService.registerSetter({
        username: body.username,
        fullName: body.fullName,
        email: body.email,
        phoneE164: body.phone,
        password: body.password,
        setterCode: body.setterCode,
        subjectSpecialty: body.subjectSpecialty,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      if (created.pendingSetup) {
        const issued = authService.issuePasswordSetupToken({
          userId: created.userId,
          role: 'setter',
          issuedBy: req.auth!.userId,
        });
        res.status(201).json({ ...created, setupCode: issued.setupCode, setupExpiresAt: issued.expiresAt });
        return;
      }
      res.status(201).json(created);
    })
  );

  app.patch(
    '/api/admin/setters/:setterId/status',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const setterId = z.string().uuid().parse(req.params.setterId);
      const body = z.object({ status: z.enum(['active', 'suspended']) }).parse(req.body);
      questionBankService.setSetterStatus({
        setterId,
        status: body.status,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ updated: true });
    }
  );

  app.get('/api/admin/questions', requireAuth, requireRole('admin'), requireMfaVerified, (req, res) => {
    const status = req.query.status as 'submitted' | 'approved' | 'rejected' | 'archived' | undefined;
    const topicId = typeof req.query.topicId === 'string' ? z.string().uuid().parse(req.query.topicId) : undefined;
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const limit = req.query.limit ? Number(req.query.limit) : 100;
    const offset = req.query.offset ? Number(req.query.offset) : 0;
    res.json({ questions: questionBankService.listQuestionsForAdmin({ status, topicId, search, limit, offset }) });
  });

  app.post(
    '/api/admin/questions/:questionId/review',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const questionId = z.string().uuid().parse(req.params.questionId);
      const body = z
        .object({
          decision: z.enum(['approved', 'rejected', 'archived']),
          notes: z.string().max(500).optional(),
        })
        .parse(req.body);
      questionBankService.reviewQuestion({
        questionId,
        decision: body.decision,
        notes: body.notes,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ reviewed: true, decision: body.decision });
    }
  );

  app.post(
    '/api/admin/questions/review-batch',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          questionIds: z.array(z.string().uuid()).min(1).max(500),
          decision: z.enum(['approved', 'rejected', 'archived']),
          notes: z.string().max(500).optional(),
        })
        .parse(req.body);
      res.json(
        questionBankService.reviewQuestionsBatch({
          ...body,
          actorUserId: req.auth!.userId,
          actorRole: req.auth!.role,
        })
      );
    }
  );

  app.post(
    '/api/admin/papers/generate',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          examId: z.string().uuid(),
          enforceMinApprovedBankTarget: z.boolean().optional(),
        })
        .parse(req.body);
      const result = questionBankService.generateExamPaper({
        examId: body.examId,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
        enforceMinApprovedBankTarget: body.enforceMinApprovedBankTarget,
      });
      res.status(201).json(result);
    }
  );

  app.get('/api/admin/papers/generated/:examId', requireAuth, requireRole('admin'), requireMfaVerified, (req, res) => {
    const examId = z.string().uuid().parse(req.params.examId);
    res.json({ report: questionBankService.getGeneratedPaperReport(examId) });
  });

  app.get('/api/admin/offline-releases', requireAuth, requireRole('admin'), requireMfaVerified, (_req, res) => {
    res.json({
      authorizations: offlineReleaseService.listOfflineAuthorizations(100),
      syncedEvents: offlineReleaseService.listSyncedAuditEvents(100),
    });
  });

  app.post(
    '/api/admin/offline-releases/issue',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const body = z
        .object({
          examId: z.string().uuid(),
          centreId: z.string().uuid(),
          ttlSeconds: z.number().int().min(60).max(86400).optional(),
        })
        .parse(req.body);
      const issued = offlineReleaseService.issueOfflineReleaseAuthorization({
        examId: body.examId,
        centreId: body.centreId,
        ttlSeconds: body.ttlSeconds,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.status(201).json(issued);
    }
  );

  app.post(
    '/api/admin/offline-releases/:id/revoke',
    requireAuth,
    requireRole('admin'),
    requireMfaVerified,
    requireCsrf,
    (req, res) => {
      const offlineReleaseAuthId = z.string().uuid().parse(req.params.id);
      const body = z.object({ reason: z.string().min(3).max(200) }).parse(req.body);
      offlineReleaseService.revokeOfflineReleaseAuthorization({
        offlineReleaseAuthId,
        reason: body.reason,
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
      });
      res.json({ revoked: true });
    }
  );

  // Offline Centre Gateway Endpoints (Authenticated by unique Centre Credential, never shared)
  app.post('/api/offline/credentials/verify', (req, res) => {
    const body = z
      .object({
        centreId: z.string().uuid(),
        centreSecret: z.string().min(10).max(200),
      })
      .parse(req.body);
    res.json(
      centreManagementService.verifyCentreCredentialOnline({
        centreId: body.centreId,
        rawSecret: body.centreSecret,
      })
    );
  });

  app.post('/api/offline/release/verify', (req, res) => {
    const body = z
      .object({
        centreId: z.string().uuid(),
        examId: z.string().uuid(),
        centreSecret: z.string().min(10).max(200),
        payloadB64u: z.string().min(20).max(200),
      })
      .parse(req.body);
    res.json(
      offlineReleaseService.verifyAndConsumeOfflineReleaseOnServer({
        centreId: body.centreId,
        examId: body.examId,
        centreRawSecret: body.centreSecret,
        payloadB64u: body.payloadB64u,
      })
    );
  });

  app.post('/api/offline/audit/sync', (req, res) => {
    const body = z
      .object({
        centreId: z.string().uuid(),
        centreSecret: z.string().min(10).max(200),
        events: z
          .array(
            z.object({
              eventId: z.string().min(4).max(100),
              centreId: z.string().uuid(),
              examId: z.string().uuid(),
              releaseRequestId: z.string().uuid(),
              nonceHex: z.string().regex(/^[0-9a-f]{24}$/i),
              eventType: z.string().min(2).max(100),
              eventTimestamp: z.string().datetime(),
              credentialId: z.string().uuid(),
              paperVersionId: z.string().uuid(),
              plaintextSha256: z.string().regex(/^[0-9a-f]{64}$/i),
              signatureB64u: z.string().min(20).max(200),
            })
          )
          .min(1)
          .max(200),
      })
      .parse(req.body);
    res.json(
      offlineReleaseService.syncOfflineAuditEvents({
        centreId: body.centreId,
        centreRawSecret: body.centreSecret,
        events: body.events,
      })
    );
  });

  // Explicit default-deny guards: Administrators & Conductors NEVER get paper read endpoints or storage access
  app.use(
    '/api/papers',
    requireAuth,
    asyncHandler(async (req, res) => {
      audit.record({
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
        centreId: req.auth!.centreId,
        action: 'paper.unauthorized_route_attempt',
        result: 'denied',
        metadata: { path: req.originalUrl, method: req.method },
      });
      await leakDetectionService.evaluateSignal({
        type: 'paper.unauthorized_access',
        actorUserId: req.auth!.userId,
        actorRole: req.auth!.role,
        sessionId: req.auth!.sessionId,
        ipAddress: req.ip ?? 'unknown',
        details: `Unauthorized direct /api/papers probe by ${req.auth!.role} (${req.originalUrl}).`,
      });
      res.status(403).json({ error: 'Forbidden: direct paper access is prohibited.' });
    })
  );

  app.use(
    '/storage',
    asyncHandler(async (req, res) => {
      await leakDetectionService.evaluateSignal({
        type: 'paper.unauthorized_access',
        actorUserId: req.auth?.userId ?? null,
        actorRole: req.auth?.role ?? 'anonymous',
        ipAddress: req.ip ?? 'unknown',
        details: `Direct /storage/encrypted_papers access probe (${req.originalUrl}).`,
      });
      res.status(403).json({ error: 'Forbidden: encrypted paper storage is not publicly accessible.' });
    })
  );

  // Serve built frontend bundle on same origin in production / single-port hosting
  if (config.serveFrontend && fs.existsSync(config.frontendDistDir)) {
    app.use(express.static(config.frontendDistDir));
    app.get(/^(?!\/(?:api|storage)(?:\/|$)).*/, (_req, res) => {
      res.sendFile(path.join(config.frontendDistDir, 'index.html'));
    });
  }

  // Global error handler (no stack traces leaked to client)
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof z.ZodError) {
      res.status(400).json({
        error: 'Validation failed.',
        details: err.issues.map((e) => ({ path: e.path.join('.'), message: e.message })),
      });
      return;
    }

    const typedErr = err as Error & { statusCode?: number; code?: string; smsMode?: string };
    if (typedErr.code === 'ERR_SQLITE_ERROR' || typedErr.message?.includes('UNIQUE constraint')) {
      res.status(409).json({ error: 'Conflict: duplicate or constraint-violating record.' });
      return;
    }

    const status = typedErr.statusCode ?? 500;
    if (status >= 500 && config.nodeEnv !== 'test') {
      console.error(`[ERROR] ${req.method} ${req.originalUrl}:`, typedErr.message);
    }

    res.status(status).json({
      error: status >= 500 ? 'Internal server error.' : typedErr.message,
      ...(typedErr.smsMode ? { smsMode: typedErr.smsMode } : {}),
    });
  });

  return app;
}
