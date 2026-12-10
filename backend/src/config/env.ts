import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { z } from 'zod';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../../..');

if (process.env.NODE_ENV !== 'test') {
  dotenv.config({ path: path.join(ROOT_DIR, '.env') });
}

const hex64Schema = z.string().regex(/^[0-9a-fA-F]{64}$/, 'Must be a 64-char hex string (32 bytes)');

const rawEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  FRONTEND_ORIGIN: z.string().optional(),
  RENDER_EXTERNAL_URL: z.string().optional(),
  SERVE_FRONTEND: z.string().optional(),
  FRONTEND_DIST_DIR: z.string().optional(),
  DB_CLIENT: z.enum(['sqlite']).default('sqlite'),
  SQLITE_PATH: z.string().default(path.join(ROOT_DIR, 'data', 'exam_platform.sqlite')),
  PAPER_STORAGE_DIR: z.string().default(path.join(ROOT_DIR, 'storage', 'encrypted_papers')),
  SESSION_SECRET: z.string().optional(),
  COOKIE_SECURE: z.string().optional(),
  PAPER_KEK_HEX: z.string().optional(),
  OTP_HMAC_SECRET: z.string().optional(),
  MFA_ENC_KEY_HEX: z.string().optional(),
  ED25519_PRIVATE_KEY_B64: z.string().optional(),
  ED25519_PUBLIC_KEY_B64: z.string().optional(),
  SMS_PROVIDER: z.enum(['twilio', 'webhook', 'mock', 'none']).default('mock'),
  SMS_DEFAULT_COUNTRY_CODE: z.string().default('+91'),
  TWILIO_ACCOUNT_SID: z.string().optional(),
  TWILIO_AUTH_TOKEN: z.string().optional(),
  TWILIO_FROM_NUMBER: z.string().optional(),
  SMS_WEBHOOK_URL: z.string().optional(),
  SMS_WEBHOOK_AUTH_TOKEN: z.string().optional(),
  EMAIL_WEBHOOK_URL: z.string().optional(),
  EMAIL_WEBHOOK_AUTH_TOKEN: z.string().optional(),
  SECURITY_ALERT_EMAILS: z.string().optional(),
  SECURITY_ALERT_PHONES: z.string().optional(),
  ADMIN_BOOTSTRAP_SECRET: z.string().optional(),
});

export interface AppConfig {
  nodeEnv: 'development' | 'test' | 'production';
  port: number;
  frontendOrigin: string;
  serveFrontend: boolean;
  frontendDistDir: string;
  sqlitePath: string;
  paperStorageDir: string;
  sessionSecret: string;
  cookieSecure: boolean;
  paperKek: Buffer;
  otpHmacSecret: string;
  mfaEncKey: Buffer;
  ed25519PrivateKeyB64: string;
  ed25519PublicKeyB64: string;
  smsProvider: 'twilio' | 'webhook' | 'mock' | 'none';
  smsDefaultCountryCode: string;
  twilioAccountSid?: string;
  twilioAuthToken?: string;
  twilioFromNumber?: string;
  smsWebhookUrl?: string;
  smsWebhookAuthToken?: string;
  emailWebhookUrl?: string;
  emailWebhookAuthToken?: string;
  securityAlertEmails: string[];
  securityAlertPhones: string[];
  adminBootstrapSecret?: string;
}

function isPlaceholder(val?: string): boolean {
  return !val || val.trim() === '' || val.includes('REPLACE_WITH') || val.includes('CHANGE_ME');
}

export function loadConfig(overrides: Partial<Record<string, string | undefined>> = {}): AppConfig {
  const merged = { ...process.env, ...overrides };
  const parsed = rawEnvSchema.parse(merged);

  if (parsed.NODE_ENV === 'production') {
    if (parsed.SMS_PROVIDER === 'mock') {
      throw new Error('SECURITY VIOLATION: SMS_PROVIDER=mock is strictly forbidden in production.');
    }
    const requiredSecrets = [
      'SESSION_SECRET',
      'PAPER_KEK_HEX',
      'OTP_HMAC_SECRET',
      'MFA_ENC_KEY_HEX',
      'ED25519_PRIVATE_KEY_B64',
      'ED25519_PUBLIC_KEY_B64',
    ] as const;
    for (const key of requiredSecrets) {
      if (isPlaceholder(parsed[key])) {
        throw new Error(`SECURITY VIOLATION: ${key} must be explicitly configured in production.`);
      }
    }
  }

  // Generate ephemeral non-production runtime keys if omitted in dev/test (never hardcoded production secrets)
  const devEd25519 =
    isPlaceholder(parsed.ED25519_PRIVATE_KEY_B64) || isPlaceholder(parsed.ED25519_PUBLIC_KEY_B64)
      ? crypto.generateKeyPairSync('ed25519', {
          privateKeyEncoding: { type: 'pkcs8', format: 'der' },
          publicKeyEncoding: { type: 'spki', format: 'der' },
        })
      : null;

  const sessionSecret = !isPlaceholder(parsed.SESSION_SECRET)
    ? parsed.SESSION_SECRET!
    : crypto.randomBytes(32).toString('hex');

  const paperKekHex = !isPlaceholder(parsed.PAPER_KEK_HEX)
    ? hex64Schema.parse(parsed.PAPER_KEK_HEX)
    : crypto.randomBytes(32).toString('hex');

  const otpHmacSecret = !isPlaceholder(parsed.OTP_HMAC_SECRET)
    ? parsed.OTP_HMAC_SECRET!
    : crypto.randomBytes(32).toString('hex');

  const mfaEncKeyHex = !isPlaceholder(parsed.MFA_ENC_KEY_HEX)
    ? hex64Schema.parse(parsed.MFA_ENC_KEY_HEX)
    : crypto.randomBytes(32).toString('hex');

  const resolvePath = (p: string) => (path.isAbsolute(p) ? p : path.resolve(ROOT_DIR, p));

  return {
    nodeEnv: parsed.NODE_ENV,
    port: parsed.PORT,
    frontendOrigin:
      parsed.FRONTEND_ORIGIN ||
      parsed.RENDER_EXTERNAL_URL ||
      'http://localhost:5173',
    serveFrontend: parsed.SERVE_FRONTEND
      ? parsed.SERVE_FRONTEND === 'true'
      : parsed.NODE_ENV === 'production',
    frontendDistDir: parsed.FRONTEND_DIST_DIR
      ? resolvePath(parsed.FRONTEND_DIST_DIR)
      : path.join(ROOT_DIR, 'frontend', 'dist'),
    sqlitePath: parsed.SQLITE_PATH === ':memory:' ? ':memory:' : resolvePath(parsed.SQLITE_PATH),
    paperStorageDir: resolvePath(parsed.PAPER_STORAGE_DIR),
    sessionSecret,
    cookieSecure: parsed.COOKIE_SECURE ? parsed.COOKIE_SECURE === 'true' : parsed.NODE_ENV === 'production',
    paperKek: Buffer.from(paperKekHex, 'hex'),
    otpHmacSecret,
    mfaEncKey: Buffer.from(mfaEncKeyHex, 'hex'),
    ed25519PrivateKeyB64: devEd25519
      ? (devEd25519.privateKey as Buffer).toString('base64')
      : parsed.ED25519_PRIVATE_KEY_B64!,
    ed25519PublicKeyB64: devEd25519
      ? (devEd25519.publicKey as Buffer).toString('base64')
      : parsed.ED25519_PUBLIC_KEY_B64!,
    smsProvider: parsed.SMS_PROVIDER,
    smsDefaultCountryCode: parsed.SMS_DEFAULT_COUNTRY_CODE,
    twilioAccountSid: parsed.TWILIO_ACCOUNT_SID,
    twilioAuthToken: parsed.TWILIO_AUTH_TOKEN,
    twilioFromNumber: parsed.TWILIO_FROM_NUMBER,
    smsWebhookUrl: parsed.SMS_WEBHOOK_URL,
    smsWebhookAuthToken: parsed.SMS_WEBHOOK_AUTH_TOKEN,
    emailWebhookUrl: parsed.EMAIL_WEBHOOK_URL,
    emailWebhookAuthToken: parsed.EMAIL_WEBHOOK_AUTH_TOKEN,
    securityAlertEmails: (parsed.SECURITY_ALERT_EMAILS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    securityAlertPhones: (parsed.SECURITY_ALERT_PHONES ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    adminBootstrapSecret: !isPlaceholder(parsed.ADMIN_BOOTSTRAP_SECRET)
      ? parsed.ADMIN_BOOTSTRAP_SECRET
      : undefined,
  };
}
