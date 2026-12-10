import type { AppConfig } from '../../config/env.js';

export interface SmsSendResult {
  delivered: boolean;
  provider: 'twilio' | 'webhook' | 'mock' | 'none';
  mode: 'real_sms' | 'dev_mock' | 'unconfigured';
  messageId?: string;
  error?: string;
  /** Strictly populated ONLY in non-production dev/test mock mode. Never set in production. */
  devMockOtp?: string;
}

export interface ISmsProvider {
  readonly name: 'twilio' | 'webhook' | 'mock' | 'none';
  isConfigured(): boolean;
  sendOtpSms(toE164: string, otpCode: string, ttlMinutes: number): Promise<SmsSendResult>;
}

export function normalizePhoneE164(rawPhone: string, defaultCountryCode = '+91'): string {
  const cleaned = rawPhone.replace(/[\s\-().]/g, '');
  if (/^\+[1-9]\d{7,14}$/.test(cleaned)) {
    return cleaned;
  }
  if (/^0[1-9]\d{8,13}$/.test(cleaned)) {
    return `${defaultCountryCode}${cleaned.slice(1)}`;
  }
  if (/^[1-9]\d{9,13}$/.test(cleaned)) {
    return `${defaultCountryCode}${cleaned}`;
  }
  throw new Error('Invalid mobile number format. Expected E.164 or valid national mobile number.');
}

class TwilioSmsProvider implements ISmsProvider {
  readonly name = 'twilio' as const;

  constructor(
    private readonly accountSid?: string,
    private readonly authToken?: string,
    private readonly fromNumber?: string
  ) {}

  isConfigured(): boolean {
    return Boolean(this.accountSid && this.authToken && this.fromNumber);
  }

  async sendOtpSms(toE164: string, otpCode: string, ttlMinutes: number): Promise<SmsSendResult> {
    if (!this.isConfigured()) {
      return {
        delivered: false,
        provider: 'twilio',
        mode: 'unconfigured',
        error: 'Twilio SMS credentials (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER) are not configured.',
      };
    }

    const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(this.accountSid!)}/Messages.json`;
    const body = new URLSearchParams({
      To: toE164,
      From: this.fromNumber!,
      Body: `Your Secure Examination verification code is ${otpCode}. Valid for ${ttlMinutes} minutes. Do not share this code.`,
    });

    const authHeader = Buffer.from(`${this.accountSid}:${this.authToken}`).toString('base64');
    const resp = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${authHeader}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
    });

    if (!resp.ok) {
      return {
        delivered: false,
        provider: 'twilio',
        mode: 'real_sms',
        error: `Twilio gateway rejected SMS request (HTTP ${resp.status}).`,
      };
    }

    const json = (await resp.json()) as { sid?: string };
    return {
      delivered: true,
      provider: 'twilio',
      mode: 'real_sms',
      messageId: json.sid,
    };
  }
}

class WebhookSmsProvider implements ISmsProvider {
  readonly name = 'webhook' as const;

  constructor(
    private readonly webhookUrl?: string,
    private readonly authToken?: string
  ) {}

  isConfigured(): boolean {
    return Boolean(this.webhookUrl && this.webhookUrl.startsWith('https://'));
  }

  async sendOtpSms(toE164: string, otpCode: string, ttlMinutes: number): Promise<SmsSendResult> {
    if (!this.isConfigured()) {
      return {
        delivered: false,
        provider: 'webhook',
        mode: 'unconfigured',
        error: 'HTTPS SMS webhook URL (SMS_WEBHOOK_URL) is not configured.',
      };
    }

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (this.authToken) {
      headers.Authorization = `Bearer ${this.authToken}`;
    }

    const resp = await fetch(this.webhookUrl!, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        to: toE164,
        message: `Your Secure Examination verification code is ${otpCode}. Valid for ${ttlMinutes} minutes.`,
      }),
    });

    if (!resp.ok) {
      return {
        delivered: false,
        provider: 'webhook',
        mode: 'real_sms',
        error: `SMS webhook returned HTTP ${resp.status}.`,
      };
    }

    return {
      delivered: true,
      provider: 'webhook',
      mode: 'real_sms',
    };
  }
}

class DevMockSmsProvider implements ISmsProvider {
  readonly name = 'mock' as const;
  private readonly lastDelivered = new Map<string, string>();

  constructor(private readonly nodeEnv: AppConfig['nodeEnv']) {
    if (nodeEnv === 'production') {
      throw new Error('SECURITY VIOLATION: DevMockSmsProvider cannot be instantiated in production.');
    }
  }

  isConfigured(): boolean {
    return this.nodeEnv !== 'production';
  }

  async sendOtpSms(toE164: string, otpCode: string): Promise<SmsSendResult> {
    if (this.nodeEnv === 'production') {
      throw new Error('SECURITY VIOLATION: Mock SMS delivery is prohibited in production.');
    }
    this.lastDelivered.set(toE164, otpCode);
    return {
      delivered: true,
      provider: 'mock',
      mode: 'dev_mock',
      messageId: `dev-mock-${Date.now()}`,
      devMockOtp: otpCode,
    };
  }

  getLastOtpForTest(phoneE164: string): string | undefined {
    if (this.nodeEnv === 'production') return undefined;
    return this.lastDelivered.get(phoneE164);
  }
}

class UnconfiguredSmsProvider implements ISmsProvider {
  readonly name = 'none' as const;

  isConfigured(): boolean {
    return false;
  }

  async sendOtpSms(): Promise<SmsSendResult> {
    return {
      delivered: false,
      provider: 'none',
      mode: 'unconfigured',
      error: 'SMS integration is not configured. Configure Twilio or HTTPS SMS webhook credentials.',
    };
  }
}

export function createSmsProvider(config: AppConfig): ISmsProvider {
  switch (config.smsProvider) {
    case 'twilio':
      return new TwilioSmsProvider(
        config.twilioAccountSid,
        config.twilioAuthToken,
        config.twilioFromNumber
      );
    case 'webhook':
      return new WebhookSmsProvider(config.smsWebhookUrl, config.smsWebhookAuthToken);
    case 'mock':
      if (config.nodeEnv === 'production') {
        throw new Error('SECURITY VIOLATION: Mock SMS provider is forbidden in production.');
      }
      return new DevMockSmsProvider(config.nodeEnv);
    case 'none':
    default:
      return new UnconfiguredSmsProvider();
  }
}
