import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import { generateNumericOtp, hashOtp, verifyOtpHash } from '../../crypto/cryptoService.js';
import { runInTransaction } from '../../db/database.js';
import type { AuditService } from '../audit/auditService.js';
import type { ISmsProvider, SmsSendResult } from './smsProvider.js';

export type OtpPurpose = 'login' | 'trustee_vote' | 'admin_action' | 'password_reset' | 'registration';

export interface OtpPolicy {
  ttlSeconds: number;
  maxAttempts: number;
  resendCooldownSeconds: number;
  maxSendsPer15Min: number;
}

const DEFAULT_OTP_POLICY: OtpPolicy = {
  ttlSeconds: 300,
  maxAttempts: 5,
  resendCooldownSeconds: 30,
  maxSendsPer15Min: 5,
};

export interface IssueOtpResult {
  challengeId: string;
  expiresAt: string;
  resendAvailableAt: string;
  delivery: Omit<SmsSendResult, 'devMockOtp'> & { devMockOtp?: string };
}

export class OtpService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly smsProvider: ISmsProvider,
    private readonly audit: AuditService
  ) {}

  getPolicy(): OtpPolicy {
    const row = this.db
      .prepare("SELECT value_json FROM system_policies WHERE key = 'otp_policy'")
      .get() as { value_json: string } | undefined;

    if (!row) return DEFAULT_OTP_POLICY;
    try {
      const parsed = JSON.parse(row.value_json) as Partial<OtpPolicy>;
      return {
        ttlSeconds: Math.max(60, Math.min(900, parsed.ttlSeconds ?? DEFAULT_OTP_POLICY.ttlSeconds)),
        maxAttempts: Math.max(3, Math.min(10, parsed.maxAttempts ?? DEFAULT_OTP_POLICY.maxAttempts)),
        resendCooldownSeconds: Math.max(
          10,
          Math.min(300, parsed.resendCooldownSeconds ?? DEFAULT_OTP_POLICY.resendCooldownSeconds)
        ),
        maxSendsPer15Min: Math.max(
          2,
          Math.min(20, parsed.maxSendsPer15Min ?? DEFAULT_OTP_POLICY.maxSendsPer15Min)
        ),
      };
    } catch {
      return DEFAULT_OTP_POLICY;
    }
  }

  async issueChallenge(params: {
    userId: string;
    actorRole: string;
    phoneE164: string;
    purpose: OtpPurpose;
    requestIp: string;
  }): Promise<IssueOtpResult> {
    const policy = this.getPolicy();
    const now = new Date();
    const nowIso = now.toISOString();
    const windowStartIso = new Date(now.getTime() - 15 * 60 * 1000).toISOString();

    const { challengeId, otpCode, expiresAtIso, resendAfterIso } = runInTransaction(this.db, () => {
      // Check SMS flooding rate limit per phone/user
      const recentCountRow = this.db
        .prepare(
          `SELECT COUNT(*) as cnt FROM otp_challenges
           WHERE (user_id = ? OR phone_e164 = ?) AND created_at >= ?`
        )
        .get(params.userId, params.phoneE164, windowStartIso) as { cnt: number };

      if (recentCountRow.cnt >= policy.maxSendsPer15Min) {
        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.issue',
          result: 'denied',
          metadata: { reason: 'sms_flood_limit_exceeded', purpose: params.purpose, ip: params.requestIp },
        });
        throw Object.assign(new Error('Too many OTP requests. Please wait before requesting another code.'), {
          statusCode: 429,
        });
      }

      // Enforce resend cooldown on active challenge
      const latestActive = this.db
        .prepare(
          `SELECT id, resend_after FROM otp_challenges
           WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?
           ORDER BY created_at DESC LIMIT 1`
        )
        .get(params.userId, params.purpose, nowIso) as { id: string; resend_after: string } | undefined;

      if (latestActive && latestActive.resend_after > nowIso) {
        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.issue',
          result: 'denied',
          metadata: { reason: 'resend_cooldown_active', purpose: params.purpose },
        });
        throw Object.assign(
          new Error(`Please wait before requesting a new OTP (cooldown until ${latestActive.resend_after}).`),
          { statusCode: 429 }
        );
      }

      // Invalidate any previous unconsumed challenges for same user + purpose
      this.db
        .prepare(
          `UPDATE otp_challenges SET consumed_at = ?
           WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL`
        )
        .run(nowIso, params.userId, params.purpose);

      const challengeId = crypto.randomUUID();
      const otpCode = generateNumericOtp();
      const otpHash = hashOtp(challengeId, params.phoneE164, otpCode, this.config.otpHmacSecret);
      const expiresAtIso = new Date(now.getTime() + policy.ttlSeconds * 1000).toISOString();
      const resendAfterIso = new Date(now.getTime() + policy.resendCooldownSeconds * 1000).toISOString();

      this.db
        .prepare(
          `INSERT INTO otp_challenges (
            id, user_id, phone_e164, purpose, otp_hash, attempts, max_attempts,
            expires_at, resend_after, consumed_at, request_ip, created_at
          ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, NULL, ?, ?)`
        )
        .run(
          challengeId,
          params.userId,
          params.phoneE164,
          params.purpose,
          otpHash,
          policy.maxAttempts,
          expiresAtIso,
          resendAfterIso,
          params.requestIp,
          nowIso
        );

      return { challengeId, otpCode, expiresAtIso, resendAfterIso };
    });

    const smsResult = await this.smsProvider.sendOtpSms(
      params.phoneE164,
      otpCode,
      Math.ceil(policy.ttlSeconds / 60)
    );

    if (!smsResult.delivered) {
      // Mark challenge consumed if delivery failed so user isn't stuck on cooldown for an undelivered OTP
      this.db
        .prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?')
        .run(new Date().toISOString(), challengeId);

      this.audit.record({
        actorUserId: params.userId,
        actorRole: params.actorRole,
        action: 'otp.issue',
        result: 'failure',
        metadata: {
          purpose: params.purpose,
          provider: smsResult.provider,
          mode: smsResult.mode,
          error: smsResult.error,
        },
      });

      throw Object.assign(
        new Error(smsResult.error ?? 'SMS OTP delivery failed due to provider configuration.'),
        { statusCode: 503, smsMode: smsResult.mode }
      );
    }

    this.audit.record({
      actorUserId: params.userId,
      actorRole: params.actorRole,
      action: 'otp.issue',
      result: 'success',
      metadata: {
        challengeId,
        purpose: params.purpose,
        provider: smsResult.provider,
        mode: smsResult.mode,
      },
    });

    const deliveryResponse: IssueOtpResult['delivery'] = {
      delivered: smsResult.delivered,
      provider: smsResult.provider,
      mode: smsResult.mode,
      messageId: smsResult.messageId,
    };

    if (this.config.nodeEnv !== 'production' && smsResult.mode === 'dev_mock' && smsResult.devMockOtp) {
      deliveryResponse.devMockOtp = smsResult.devMockOtp;
    }

    return {
      challengeId,
      expiresAt: expiresAtIso,
      resendAvailableAt: resendAfterIso,
      delivery: deliveryResponse,
    };
  }

  verifyChallenge(params: {
    challengeId: string;
    userId: string;
    actorRole: string;
    purpose: OtpPurpose;
    otpCode: string;
    now?: Date;
  }): void {
    const nowIso = (params.now ?? new Date()).toISOString();

    if (!/^\d{6}$/.test(params.otpCode)) {
      throw Object.assign(new Error('OTP must be a 6-digit numeric code.'), { statusCode: 400 });
    }

    const outcome = runInTransaction(this.db, (): { ok: true } | { ok: false; statusCode: number; message: string } => {
      const challenge = this.db
        .prepare(
          `SELECT id, user_id, phone_e164, purpose, otp_hash, attempts, max_attempts, expires_at, consumed_at
           FROM otp_challenges WHERE id = ?`
        )
        .get(params.challengeId) as
        | {
            id: string;
            user_id: string;
            phone_e164: string;
            purpose: string;
            otp_hash: string;
            attempts: number;
            max_attempts: number;
            expires_at: string;
            consumed_at: string | null;
          }
        | undefined;

      if (!challenge || challenge.user_id !== params.userId || challenge.purpose !== params.purpose) {
        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.verify',
          result: 'denied',
          metadata: { reason: 'challenge_not_found_or_mismatch', challengeId: params.challengeId },
        });
        return { ok: false, statusCode: 401, message: 'Invalid OTP challenge.' };
      }

      if (challenge.consumed_at !== null) {
        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.verify',
          result: 'denied',
          metadata: { reason: 'otp_replay_attempt', challengeId: params.challengeId },
        });
        return { ok: false, statusCode: 401, message: 'This OTP has already been used or invalidated.' };
      }

      if (challenge.expires_at <= nowIso) {
        this.db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?').run(nowIso, challenge.id);
        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.verify',
          result: 'denied',
          metadata: { reason: 'otp_expired', challengeId: params.challengeId },
        });
        return { ok: false, statusCode: 401, message: 'OTP has expired. Please request a new code.' };
      }

      if (challenge.attempts >= challenge.max_attempts) {
        this.db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?').run(nowIso, challenge.id);
        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.verify',
          result: 'denied',
          metadata: { reason: 'otp_max_attempts_exceeded', challengeId: params.challengeId },
        });
        return {
          ok: false,
          statusCode: 429,
          message: 'Maximum OTP verification attempts exceeded. Request a new OTP.',
        };
      }

      const valid = verifyOtpHash(
        challenge.id,
        challenge.phone_e164,
        params.otpCode,
        challenge.otp_hash,
        this.config.otpHmacSecret
      );

      if (!valid) {
        const nextAttempts = challenge.attempts + 1;
        const shouldExhaust = nextAttempts >= challenge.max_attempts;
        this.db
          .prepare('UPDATE otp_challenges SET attempts = ?, consumed_at = ? WHERE id = ?')
          .run(nextAttempts, shouldExhaust ? nowIso : null, challenge.id);

        this.audit.record({
          actorUserId: params.userId,
          actorRole: params.actorRole,
          action: 'otp.verify',
          result: 'failure',
          metadata: {
            reason: 'invalid_otp_code',
            challengeId: challenge.id,
            attempts: nextAttempts,
            maxAttempts: challenge.max_attempts,
          },
        });

        if (shouldExhaust) {
          return {
            ok: false,
            statusCode: 429,
            message: 'Maximum OTP verification attempts exceeded. Request a new OTP.',
          };
        }
        return {
          ok: false,
          statusCode: 401,
          message: `Invalid OTP code. ${challenge.max_attempts - nextAttempts} attempt(s) remaining.`,
        };
      }

      // Single-use consumption
      this.db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?').run(nowIso, challenge.id);
      this.audit.record({
        actorUserId: params.userId,
        actorRole: params.actorRole,
        action: 'otp.verify',
        result: 'success',
        metadata: { challengeId: challenge.id, purpose: params.purpose },
      });

      return { ok: true };
    });

    if (!outcome.ok) {
      throw Object.assign(new Error(outcome.message), { statusCode: outcome.statusCode });
    }
  }
}
