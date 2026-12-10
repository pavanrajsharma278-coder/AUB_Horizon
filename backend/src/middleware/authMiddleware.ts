import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../config/env.js';
import { sha256Hex } from '../crypto/cryptoService.js';
import type { AuditService } from '../modules/audit/auditService.js';
import type { UserRole } from '../modules/auth/authService.js';

export const SESSION_COOKIE_NAME = 'exam_session';

export interface AuthContext {
  sessionId: string;
  userId: string;
  role: UserRole;
  username: string;
  fullName: string;
  centreId: string | null;
  otpVerified: boolean;
  mfaVerified: boolean;
  csrfSecret: string;
  mfaEnabled: boolean;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export function setSessionCookie(res: Response, rawToken: string, config: AppConfig): void {
  res.cookie(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'lax',
    path: '/',
    maxAge: 4 * 60 * 60 * 1000,
  });
}

export function clearSessionCookie(res: Response, config: AppConfig): void {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'lax',
    path: '/',
  });
}

export function createAuthMiddleware(db: DatabaseSync, config: AppConfig, audit: AuditService) {
  const requireAuth = (req: Request, res: Response, next: NextFunction): void => {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
    if (!rawToken) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const tokenHash = sha256Hex(rawToken);
    const nowIso = new Date().toISOString();
    const row = db
      .prepare(
        `SELECT s.id as session_id, s.user_id, s.role, s.centre_id, s.csrf_secret,
                s.otp_verified, s.mfa_verified, s.expires_at, s.revoked_at,
                u.username, u.full_name, u.status as user_status, u.mfa_enabled
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`
      )
      .get(tokenHash) as
      | {
          session_id: string;
          user_id: string;
          role: UserRole;
          centre_id: string | null;
          csrf_secret: string;
          otp_verified: number;
          mfa_verified: number;
          expires_at: string;
          revoked_at: string | null;
          username: string;
          full_name: string;
          user_status: string;
          mfa_enabled: number;
        }
      | undefined;

    if (!row || row.revoked_at !== null || row.expires_at <= nowIso || row.user_status !== 'active') {
      res.status(401).json({ error: 'Session is invalid or expired.' });
      return;
    }

    req.auth = {
      sessionId: row.session_id,
      userId: row.user_id,
      role: row.role,
      username: row.username,
      fullName: row.full_name,
      centreId: row.centre_id,
      otpVerified: row.otp_verified === 1,
      mfaVerified: row.mfa_verified === 1,
      csrfSecret: row.csrf_secret,
      mfaEnabled: row.mfa_enabled === 1,
    };
    next();
  };

  const requireCsrf = (req: Request, res: Response, next: NextFunction): void => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      next();
      return;
    }
    if (!req.auth) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const origin = req.headers.origin;
    if (origin && origin !== config.frontendOrigin) {
      audit.record({
        actorUserId: req.auth.userId,
        actorRole: req.auth.role,
        action: 'security.csrf_origin_mismatch',
        result: 'denied',
        metadata: { origin, path: req.originalUrl },
      });
      res.status(403).json({ error: 'Invalid request origin.' });
      return;
    }

    const headerToken = req.header('X-CSRF-Token');
    if (!headerToken) {
      res.status(403).json({ error: 'Missing CSRF token.' });
      return;
    }

    const a = Buffer.from(headerToken);
    const b = Buffer.from(req.auth.csrfSecret);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      audit.record({
        actorUserId: req.auth.userId,
        actorRole: req.auth.role,
        action: 'security.csrf_token_mismatch',
        result: 'denied',
        metadata: { path: req.originalUrl },
      });
      res.status(403).json({ error: 'Invalid CSRF token.' });
      return;
    }

    next();
  };

  const requireRole = (...allowedRoles: UserRole[]) => {
    return (req: Request, res: Response, next: NextFunction): void => {
      if (!req.auth) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }
      if (!allowedRoles.includes(req.auth.role)) {
        audit.record({
          actorUserId: req.auth.userId,
          actorRole: req.auth.role,
          centreId: req.auth.centreId,
          action: 'authz.role_denied',
          result: 'denied',
          metadata: { requiredRoles: allowedRoles, path: req.originalUrl },
        });
        res.status(403).json({ error: 'Forbidden: insufficient role privileges.' });
        return;
      }
      next();
    };
  };

  const requireOtpVerified = (req: Request, res: Response, next: NextFunction): void => {
    if (!req.auth || !req.auth.otpVerified) {
      res.status(403).json({ error: 'Mobile SMS OTP verification required.' });
      return;
    }
    next();
  };

  const requireMfaVerified = (req: Request, res: Response, next: NextFunction): void => {
    if (!req.auth) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (req.auth.mfaEnabled && !req.auth.mfaVerified) {
      res.status(403).json({ error: 'Authenticator MFA verification required.' });
      return;
    }
    next();
  };

  return {
    requireAuth,
    requireCsrf,
    requireRole,
    requireOtpVerified,
    requireMfaVerified,
  };
}
