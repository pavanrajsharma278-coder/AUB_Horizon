import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../../config/env.js';
import type { ISmsProvider } from '../otp/smsProvider.js';

export type ThreatSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

const FORBIDDEN_SNIPPET = /(password|otp|secret|private.?key|kek|dek|plaintext|answers)/i;

function sanitizeAlertSummary(text: string): string {
  if (FORBIDDEN_SNIPPET.test(text)) {
    return text.replace(/(password|otp|secret|private.?key|kek|dek|plaintext|answers)\s*[:=]\s*\S+/gi, '$1=[REDACTED]');
  }
  return text.slice(0, 500);
}

export class NotificationService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AppConfig,
    private readonly smsProvider: ISmsProvider
  ) {}

  async dispatchIncidentAlerts(params: {
    incidentId: string;
    severity: ThreatSeverity;
    examId?: string | null;
    paperVersionId?: string | null;
    reason: string;
  }): Promise<void> {
    const nowIso = new Date().toISOString();
    const safeReason = sanitizeAlertSummary(params.reason);
    const summary = `[${params.severity}] Incident ${params.incidentId}: ${safeReason}`;

    // 1. Always create in-application alert for administrators
    this.recordNotification({
      incidentId: params.incidentId,
      channel: 'in_app',
      recipientRole: 'admin',
      recipientRef: 'all-admins',
      severity: params.severity,
      summary,
      deliveryStatus: 'delivered',
      createdAt: nowIso,
    });

    // For HIGH and CRITICAL incidents, also alert all active trustees in-app
    if (params.severity === 'HIGH' || params.severity === 'CRITICAL') {
      this.recordNotification({
        incidentId: params.incidentId,
        channel: 'in_app',
        recipientRole: 'trustee',
        recipientRef: 'all-active-trustees',
        severity: params.severity,
        summary,
        deliveryStatus: 'delivered',
        createdAt: nowIso,
      });
    }

    // 2. Configurable Email Webhook for MEDIUM / HIGH / CRITICAL
    if (params.severity !== 'LOW') {
      const emails = this.config.securityAlertEmails;
      if (this.config.emailWebhookUrl && emails.length > 0) {
        for (const email of emails) {
          let status: 'delivered' | 'failed' = 'delivered';
          try {
            const headers: Record<string, string> = { 'Content-Type': 'application/json' };
            if (this.config.emailWebhookAuthToken) {
              headers.Authorization = `Bearer ${this.config.emailWebhookAuthToken}`;
            }
            const resp = await fetch(this.config.emailWebhookUrl, {
              method: 'POST',
              headers,
              body: JSON.stringify({
                to: email,
                subject: `[AegisExam ${params.severity}] Security Incident ${params.incidentId}`,
                text: summary,
              }),
            });
            if (!resp.ok) status = 'failed';
          } catch {
            status = 'failed';
          }
          this.recordNotification({
            incidentId: params.incidentId,
            channel: 'email',
            recipientRole: 'security_team',
            recipientRef: email,
            severity: params.severity,
            summary,
            deliveryStatus: status,
            createdAt: nowIso,
          });
        }
      } else {
        this.recordNotification({
          incidentId: params.incidentId,
          channel: 'email',
          recipientRole: 'security_team',
          recipientRef: emails[0] ?? 'unconfigured',
          severity: params.severity,
          summary,
          deliveryStatus: this.config.nodeEnv === 'production' ? 'unconfigured' : 'mock_dev',
          createdAt: nowIso,
        });
      }
    }

    // 3. Critical SMS alerts to designated trustees & security team (reuses ISmsProvider without OTPs)
    if (params.severity === 'CRITICAL') {
      const trusteePhones = this.db
        .prepare(
          `SELECT u.phone_e164, t.slot_number
           FROM trustees t
           JOIN users u ON u.id = t.user_id
           WHERE t.status = 'active' AND u.status = 'active'`
        )
        .all() as Array<{ phone_e164: string; slot_number: number }>;

      const recipients = [
        ...trusteePhones.map((t) => ({ role: `trustee_slot_${t.slot_number}`, phone: t.phone_e164 })),
        ...this.config.securityAlertPhones.map((p) => ({ role: 'security_team', phone: p })),
      ];

      for (const rec of recipients) {
        let deliveryStatus: 'delivered' | 'mock_dev' | 'unconfigured' | 'failed' = 'unconfigured';
        if (this.smsProvider.isConfigured()) {
          if (this.smsProvider.name === 'mock') {
            deliveryStatus = this.config.nodeEnv === 'production' ? 'unconfigured' : 'mock_dev';
          } else {
            try {
              const res = await this.smsProvider.sendOtpSms(rec.phone, 'LOCKDOWN', 0);
              deliveryStatus = res.delivered ? 'delivered' : 'failed';
            } catch {
              deliveryStatus = 'failed';
            }
          }
        }
        this.recordNotification({
          incidentId: params.incidentId,
          channel: 'sms',
          recipientRole: rec.role,
          recipientRef: `${rec.phone.slice(0, 4)}****${rec.phone.slice(-3)}`,
          severity: params.severity,
          summary,
          deliveryStatus,
          createdAt: nowIso,
        });
      }
    }
  }

  private recordNotification(params: {
    incidentId: string;
    channel: 'in_app' | 'email' | 'sms' | 'security_team';
    recipientRole: string;
    recipientRef: string;
    severity: ThreatSeverity;
    summary: string;
    deliveryStatus: 'delivered' | 'queued' | 'mock_dev' | 'unconfigured' | 'failed';
    createdAt: string;
  }) {
    this.db
      .prepare(
        `INSERT INTO security_notifications (
          id, incident_id, channel, recipient_role, recipient_ref, severity,
          summary, delivery_status, acknowledged_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
      )
      .run(
        crypto.randomUUID(),
        params.incidentId,
        params.channel,
        params.recipientRole,
        params.recipientRef,
        params.severity,
        params.summary,
        params.deliveryStatus,
        params.createdAt
      );
  }

  listNotifications(limit = 50, role?: string) {
    if (role) {
      return this.db
        .prepare(
          `SELECT * FROM security_notifications
           WHERE recipient_role = ? OR recipient_role = 'all-admins'
           ORDER BY created_at DESC LIMIT ?`
        )
        .all(role, limit);
    }
    return this.db
      .prepare('SELECT * FROM security_notifications ORDER BY created_at DESC LIMIT ?')
      .all(limit);
  }
}
