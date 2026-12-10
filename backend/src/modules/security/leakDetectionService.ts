import type { LockdownService } from './lockdownService.js';
import type { ThreatSeverity } from './notificationService.js';

export type SecuritySignalType =
  | 'auth.failed_login'
  | 'otp.failed_attempt'
  | 'paper.unauthorized_access'
  | 'centre.cross_access_attempt'
  | 'exam.outside_window_attempt'
  | 'token.replay_attempt'
  | 'token.revoked_attempt'
  | 'token.binding_mismatch'
  | 'api.bulk_access_burst'
  | 'integrity.file_tamper'
  | 'integrity.hash_mismatch'
  | 'integrity.signature_invalid'
  | 'integrity.version_substitution'
  | 'integrity.metadata_mismatch'
  | 'key.unauthorized_access'
  | 'permission.unauthorized_change'
  | 'paper.confirmed_compromise';

export interface SecuritySignal {
  type: SecuritySignalType;
  examId?: string | null;
  paperVersionId?: string | null;
  actorUserId?: string | null;
  actorRole?: string | null;
  sessionId?: string | null;
  ipAddress?: string;
  details?: string;
  metadata?: Record<string, unknown>;
}

interface SlidingCounter {
  timestamps: number[];
}

export class LeakDetectionService {
  private readonly counters = new Map<string, SlidingCounter>();

  constructor(private readonly lockdown: LockdownService) {}

  private recordAndCount(bucketKey: string, windowMs: number, nowMs = Date.now()): number {
    const entry = this.counters.get(bucketKey) ?? { timestamps: [] };
    const cutoff = nowMs - windowMs;
    entry.timestamps = entry.timestamps.filter((t) => t >= cutoff);
    entry.timestamps.push(nowMs);
    this.counters.set(bucketKey, entry);
    return entry.timestamps.length;
  }

  /**
   * Deterministic risk classification + correlation with false-positive protection:
   * - Single failed login -> LOW (monitor only, never locks exam)
   * - Repeated OTP failures -> MEDIUM (notify admin, never locks exam)
   * - Unauthorized paper/centre probe or token replay -> HIGH (restrict session/tokens);
   *   escalates to CRITICAL Lockdown on correlated bursts or repeat attacks
   * - Integrity/signature/key-access/confirmed compromise -> immediate CRITICAL Lockdown
   */
  async evaluateSignal(signal: SecuritySignal) {
    const nowMs = Date.now();
    const actorKey = signal.actorUserId ?? signal.ipAddress ?? 'anonymous';
    const examKey = signal.examId ?? 'global';

    let severity: ThreatSeverity = 'LOW';
    let riskScore = 15;
    let reason = signal.details ?? `Security signal observed: ${signal.type}`;
    let terminateSuspiciousSession = false;
    let revokeUserTokens = false;

    switch (signal.type) {
      case 'auth.failed_login': {
        const count = this.recordAndCount(`login_fail:${actorKey}`, 10 * 60 * 1000, nowMs);
        if (count >= 5) {
          severity = 'MEDIUM';
          riskScore = 50;
          reason = `Repeated failed logins (${count} in 10m) for principal; account throttling engaged.`;
        } else {
          // False-positive protection: single ordinary failed login is LOW monitor only
          return { severity: 'LOW' as const, riskScore: 10, incidentCreated: false };
        }
        break;
      }

      case 'otp.failed_attempt': {
        const count = this.recordAndCount(`otp_fail:${actorKey}`, 10 * 60 * 1000, nowMs);
        if (count >= 4) {
          severity = 'MEDIUM';
          riskScore = 55;
          reason = `Repeated OTP verification failures (${count} in 10m); authentication restricted.`;
        } else {
          return { severity: 'LOW' as const, riskScore: 15, incidentCreated: false };
        }
        break;
      }

      case 'paper.unauthorized_access':
      case 'centre.cross_access_attempt':
      case 'exam.outside_window_attempt': {
        const count = this.recordAndCount(`unauth:${actorKey}:${examKey}`, 5 * 60 * 1000, nowMs);
        const globalUnauth = this.recordAndCount(`unauth_exam:${examKey}`, 5 * 60 * 1000, nowMs);
        if (count >= 3 || globalUnauth >= 6) {
          severity = 'CRITICAL';
          riskScore = 92;
          reason = `Repeated unauthorized access probes (${count} by actor / ${globalUnauth} on exam) indicating active leak attempt.`;
          terminateSuspiciousSession = true;
          revokeUserTokens = true;
        } else {
          severity = 'HIGH';
          riskScore = 72;
          reason = signal.details ?? `Credible unauthorized ${signal.type} blocked and investigated.`;
          terminateSuspiciousSession = count >= 2;
        }
        break;
      }

      case 'token.replay_attempt':
      case 'token.revoked_attempt':
      case 'token.binding_mismatch': {
        const count = this.recordAndCount(`tok_abuse:${examKey}`, 5 * 60 * 1000, nowMs);
        if (count >= 2) {
          severity = 'CRITICAL';
          riskScore = 95;
          reason = `Multiple token replay/binding-mismatch events (${count} in 5m); emergency lockdown activated.`;
          terminateSuspiciousSession = true;
          revokeUserTokens = true;
        } else {
          severity = 'HIGH';
          riskScore = 78;
          reason = signal.details ?? `Token replay or binding violation detected; session restricted.`;
          terminateSuspiciousSession = true;
          revokeUserTokens = true;
        }
        break;
      }

      case 'api.bulk_access_burst': {
        const count = this.recordAndCount(`bulk:${actorKey}`, 60 * 1000, nowMs);
        if (count >= 2) {
          severity = 'CRITICAL';
          riskScore = 94;
          reason = `Sustained suspicious bulk API access burst detected from ${actorKey}.`;
          terminateSuspiciousSession = true;
          revokeUserTokens = true;
        } else {
          severity = 'HIGH';
          riskScore = 75;
          reason = signal.details ?? 'Suspicious bulk paper/API request burst detected.';
          terminateSuspiciousSession = true;
        }
        break;
      }

      case 'integrity.file_tamper':
      case 'integrity.hash_mismatch':
      case 'integrity.signature_invalid':
      case 'integrity.version_substitution':
      case 'integrity.metadata_mismatch':
      case 'key.unauthorized_access':
      case 'permission.unauthorized_change':
      case 'paper.confirmed_compromise': {
        severity = 'CRITICAL';
        riskScore = 100;
        reason = signal.details ?? `Critical integrity or compromise event: ${signal.type}`;
        terminateSuspiciousSession = true;
        revokeUserTokens = true;
        break;
      }
    }

    const incident = await this.lockdown.handleDetectedEvent({
      severity,
      examId: signal.examId,
      paperVersionId: signal.paperVersionId,
      actorUserId: signal.actorUserId,
      actorRole: signal.actorRole,
      sessionId: signal.sessionId,
      sourceMetadata: {
        ipAddress: signal.ipAddress ?? 'unknown',
        ...(signal.metadata ?? {}),
      },
      detectionRule: signal.type,
      riskScore,
      reason,
      terminateSuspiciousSession,
      revokeUserTokens,
    });

    return { ...incident, incidentCreated: true };
  }
}
