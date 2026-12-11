import crypto from 'node:crypto';
import argon2 from 'argon2';
import * as OTPAuth from 'otpauth';

export interface EncryptedPaperEnvelope {
  ciphertext: Buffer;
  contentIvHex: string;
  contentAuthTagHex: string;
  wrappedDekHex: string;
  dekWrapIvHex: string;
  dekWrapTagHex: string;
  plaintextSha256: string;
}

export interface ExamAccessTokenClaims {
  jti: string;
  sub: string; // student_user_id
  examId: string;
  centreId: string;
  paperVersionId: string;
  sessionId: string;
  watermarkTag: string;
  iat: number; // unix seconds
  exp: number; // unix seconds
}

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(',')}}`;
}

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19456, // 19 MiB (OWASP Argon2id baseline)
    timeCost: 2,
    parallelism: 1,
  });
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

export function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function generateNumericOtp(): string {
  return crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');
}

export function hashOtp(challengeId: string, phoneE164: string, otp: string, hmacSecret: string): string {
  return crypto
    .createHmac('sha256', hmacSecret)
    .update(`${challengeId}:${phoneE164}:${otp}`)
    .digest('hex');
}

export function verifyOtpHash(
  challengeId: string,
  phoneE164: string,
  otp: string,
  expectedHashHex: string,
  hmacSecret: string
): boolean {
  const actualHex = hashOtp(challengeId, phoneE164, otp, hmacSecret);
  const a = Buffer.from(actualHex, 'hex');
  const b = Buffer.from(expectedHashHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function encryptPaperEnvelope(
  plaintext: Buffer,
  kek: Buffer,
  aadContext: { paperId: string; versionNumber: number }
): EncryptedPaperEnvelope {
  if (kek.length !== 32) {
    throw new Error('KEK must be exactly 32 bytes (256 bits).');
  }

  const dek = crypto.randomBytes(32);
  try {
    const contentIv = crypto.randomBytes(12);
    const contentAad = Buffer.from(`paper:${aadContext.paperId}:v${aadContext.versionNumber}`);
    const contentCipher = crypto.createCipheriv('aes-256-gcm', dek, contentIv);
    contentCipher.setAAD(contentAad);
    const ciphertext = Buffer.concat([contentCipher.update(plaintext), contentCipher.final()]);
    const contentAuthTag = contentCipher.getAuthTag();

    const wrapIv = crypto.randomBytes(12);
    const wrapAad = Buffer.from(`dek-wrap:${aadContext.paperId}:v${aadContext.versionNumber}`);
    const wrapCipher = crypto.createCipheriv('aes-256-gcm', kek, wrapIv);
    wrapCipher.setAAD(wrapAad);
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const dekWrapTag = wrapCipher.getAuthTag();

    return {
      ciphertext,
      contentIvHex: contentIv.toString('hex'),
      contentAuthTagHex: contentAuthTag.toString('hex'),
      wrappedDekHex: wrappedDek.toString('hex'),
      dekWrapIvHex: wrapIv.toString('hex'),
      dekWrapTagHex: dekWrapTag.toString('hex'),
      plaintextSha256: sha256Hex(plaintext),
    };
  } finally {
    dek.fill(0);
  }
}

export function decryptPaperEnvelope(
  envelope: EncryptedPaperEnvelope,
  kek: Buffer,
  aadContext: { paperId: string; versionNumber: number }
): Buffer {
  if (kek.length !== 32) {
    throw new Error('KEK must be exactly 32 bytes (256 bits).');
  }

  const wrapAad = Buffer.from(`dek-wrap:${aadContext.paperId}:v${aadContext.versionNumber}`);
  const unwrapDecipher = crypto.createDecipheriv(
    'aes-256-gcm',
    kek,
    Buffer.from(envelope.dekWrapIvHex, 'hex')
  );
  unwrapDecipher.setAAD(wrapAad);
  unwrapDecipher.setAuthTag(Buffer.from(envelope.dekWrapTagHex, 'hex'));
  const dek = Buffer.concat([
    unwrapDecipher.update(Buffer.from(envelope.wrappedDekHex, 'hex')),
    unwrapDecipher.final(),
  ]);

  try {
    const contentAad = Buffer.from(`paper:${aadContext.paperId}:v${aadContext.versionNumber}`);
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(envelope.contentIvHex, 'hex')
    );
    decipher.setAAD(contentAad);
    decipher.setAuthTag(Buffer.from(envelope.contentAuthTagHex, 'hex'));
    const plaintext = Buffer.concat([decipher.update(envelope.ciphertext), decipher.final()]);

    const actualHash = sha256Hex(plaintext);
    const a = Buffer.from(actualHash, 'hex');
    const b = Buffer.from(envelope.plaintextSha256, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new Error('CRYPTOGRAPHIC INTEGRITY FAILURE: Decrypted paper SHA-256 mismatch.');
    }

    return plaintext;
  } finally {
    dek.fill(0);
  }
}

export function encryptStringAtRest(plaintext: string, key: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}

export function decryptStringAtRest(encoded: string, key: Buffer): string {
  const parts = encoded.split(':');
  if (parts.length !== 3) throw new Error('Malformed encrypted payload');
  const [ivHex, tagHex, ctHex] = parts as [string, string, string];
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const pt = Buffer.concat([decipher.update(Buffer.from(ctHex, 'hex')), decipher.final()]);
  return pt.toString('utf8');
}

export function signEd25519Payload(payload: unknown, privateKeyB64: string): string {
  const key = crypto.createPrivateKey({
    key: Buffer.from(privateKeyB64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const data = Buffer.from(canonicalize(payload), 'utf8');
  return crypto.sign(null, data, key).toString('base64url');
}

export function verifyEd25519Payload(payload: unknown, signatureB64Url: string, publicKeyB64: string): boolean {
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(publicKeyB64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const data = Buffer.from(canonicalize(payload), 'utf8');
    return crypto.verify(null, data, key, Buffer.from(signatureB64Url, 'base64url'));
  } catch {
    return false;
  }
}

export function issueExamAccessToken(claims: ExamAccessTokenClaims, privateKeyB64: string): string {
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'EXAM-ACCESS' })).toString('base64url');
  const claimsB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signingInput = `${headerB64}.${claimsB64}`;
  const key = crypto.createPrivateKey({
    key: Buffer.from(privateKeyB64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const sigB64 = crypto.sign(null, Buffer.from(signingInput, 'utf8'), key).toString('base64url');
  return `${signingInput}.${sigB64}`;
}

export function verifyExamAccessToken(
  token: string,
  publicKeyB64: string,
  nowEpochSec = Math.floor(Date.now() / 1000)
): ExamAccessTokenClaims {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid exam access token format');
  }
  const [headerB64, claimsB64, sigB64] = parts as [string, string, string];
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as { alg?: string; typ?: string };
  if (header.alg !== 'EdDSA' || header.typ !== 'EXAM-ACCESS') {
    throw new Error('Invalid exam access token header');
  }

  const key = crypto.createPublicKey({
    key: Buffer.from(publicKeyB64, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const valid = crypto.verify(
    null,
    Buffer.from(`${headerB64}.${claimsB64}`, 'utf8'),
    key,
    Buffer.from(sigB64, 'base64url')
  );
  if (!valid) {
    throw new Error('Invalid Ed25519 signature on exam access token');
  }

  const claims = JSON.parse(Buffer.from(claimsB64, 'base64url').toString('utf8')) as ExamAccessTokenClaims;
  if (typeof claims.exp !== 'number' || claims.exp <= nowEpochSec) {
    throw new Error('Exam access token expired');
  }
  return claims;
}

export function generateTotpSetup(label: string): { base32Secret: string; otpauthUri: string } {
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: 'SecureExamPlatform',
    label,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret,
  });
  return {
    base32Secret: secret.base32,
    otpauthUri: totp.toString(),
  };
}

export function verifyTotpCode(base32Secret: string, code: string): boolean {
  if (!/^\d{6}$/.test(code)) return false;
  const totp = new OTPAuth.TOTP({
    issuer: 'SecureExamPlatform',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(base32Secret),
  });
  const delta = totp.validate({ token: code, window: 1 });
  return delta !== null;
}

// ============================================================================
// COMPACT <= 200-BYTE Ed25519 OFFLINE RELEASE PAYLOAD & CENTRE CREDENTIAL CERT
// ============================================================================

export const OFFLINE_RELEASE_MAGIC = 0xae;
export const OFFLINE_RELEASE_VERSION = 0x01;
export const OFFLINE_RELEASE_BODY_BYTES = 73;
export const OFFLINE_RELEASE_SIG_BYTES = 64;
export const OFFLINE_RELEASE_RAW_BYTES = OFFLINE_RELEASE_BODY_BYTES + OFFLINE_RELEASE_SIG_BYTES; // 137 bytes
export const OFFLINE_RELEASE_MAX_BYTES = 200;

export interface OfflineReleaseClaims {
  examId: string;
  centreId: string;
  releaseRequestId: string;
  paperVersionNumber: number;
  issuedAt: number; // unix seconds uint32
  expiresAt: number; // unix seconds uint32
  nonceHex: string; // 24 hex chars (12 bytes)
}

export interface SignedOfflineReleasePayload {
  payloadB64u: string;
  rawBytesLength: number;
  serializedBytesLength: number;
  claims: OfflineReleaseClaims;
}

export interface OfflineCentreCredentialCert {
  credId: string;
  centreId: string;
  connectivityMode: 'ONLINE' | 'OFFLINE_CAPABLE';
  secretSha256: string;
  issuedAt: number;
  expiresAt: number;
}

function uuidToBytes16(uuid: string): Buffer {
  const cleaned = uuid.replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(cleaned)) {
    throw new Error(`Invalid UUID for compact offline encoding: ${uuid}`);
  }
  return Buffer.from(cleaned, 'hex');
}

function bytes16ToUuid(buf: Buffer): string {
  if (buf.length !== 16) {
    throw new Error('UUID buffer must be 16 bytes.');
  }
  const h = buf.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/**
 * Serializes and signs an offline release authorization into a compact binary
 * Ed25519 structure (137 raw bytes, 183 base64url bytes — strictly <= 200 bytes)
 * without truncating the 64-byte Ed25519 signature.
 */
export function encodeAndSignOfflineRelease(
  claims: OfflineReleaseClaims,
  privateKeyB64: string
): SignedOfflineReleasePayload {
  if (!/^[0-9a-f]{24}$/i.test(claims.nonceHex)) {
    throw new Error('Offline release nonce must be 12 bytes (24 hex chars).');
  }
  if (!Number.isInteger(claims.paperVersionNumber) || claims.paperVersionNumber < 1 || claims.paperVersionNumber > 65535) {
    throw new Error('Paper version number out of uint16 range.');
  }
  if (claims.expiresAt <= claims.issuedAt) {
    throw new Error('Offline release expiresAt must be after issuedAt.');
  }

  const body = Buffer.allocUnsafe(OFFLINE_RELEASE_BODY_BYTES);
  body.writeUInt8(OFFLINE_RELEASE_MAGIC, 0);
  body.writeUInt8(OFFLINE_RELEASE_VERSION, 1);
  body.writeUInt8(0x01, 2); // flags: offline release enabled
  uuidToBytes16(claims.examId).copy(body, 3);
  uuidToBytes16(claims.centreId).copy(body, 19);
  uuidToBytes16(claims.releaseRequestId).copy(body, 35);
  body.writeUInt32BE(claims.issuedAt >>> 0, 51);
  body.writeUInt32BE(claims.expiresAt >>> 0, 55);
  Buffer.from(claims.nonceHex, 'hex').copy(body, 59);
  body.writeUInt16BE(claims.paperVersionNumber, 71);

  const key = crypto.createPrivateKey({
    key: Buffer.from(privateKeyB64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const sig = crypto.sign(null, body, key);
  if (sig.length !== OFFLINE_RELEASE_SIG_BYTES) {
    throw new Error(`Unexpected Ed25519 signature length: ${sig.length}`);
  }

  const full = Buffer.concat([body, sig]);
  const payloadB64u = full.toString('base64url');
  const rawBytesLength = full.length;
  const serializedBytesLength = Buffer.byteLength(payloadB64u, 'utf8');

  if (rawBytesLength > OFFLINE_RELEASE_MAX_BYTES || serializedBytesLength > OFFLINE_RELEASE_MAX_BYTES) {
    throw new Error(`Offline release payload exceeds ${OFFLINE_RELEASE_MAX_BYTES}-byte limit.`);
  }

  return {
    payloadB64u,
    rawBytesLength,
    serializedBytesLength,
    claims,
  };
}

export function verifyOfflineReleasePayload(
  payloadB64u: string,
  publicKeyB64: string,
  nowEpochSec = Math.floor(Date.now() / 1000)
): OfflineReleaseClaims {
  const serializedBytes = Buffer.byteLength(payloadB64u, 'utf8');
  if (serializedBytes > OFFLINE_RELEASE_MAX_BYTES) {
    throw new Error(`Offline release payload exceeds ${OFFLINE_RELEASE_MAX_BYTES} bytes.`);
  }
  const full = Buffer.from(payloadB64u, 'base64url');
  if (full.length !== OFFLINE_RELEASE_RAW_BYTES) {
    throw new Error(`Invalid offline release binary size: ${full.length} bytes.`);
  }
  const body = full.subarray(0, OFFLINE_RELEASE_BODY_BYTES);
  const sig = full.subarray(OFFLINE_RELEASE_BODY_BYTES);

  if (body.readUInt8(0) !== OFFLINE_RELEASE_MAGIC || body.readUInt8(1) !== OFFLINE_RELEASE_VERSION) {
    throw new Error('Invalid offline release header or version.');
  }

  const key = crypto.createPublicKey({
    key: Buffer.from(publicKeyB64, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const sigValid = crypto.verify(null, body, key, sig);
  if (!sigValid) {
    throw new Error('Invalid Ed25519 signature on offline release payload.');
  }

  const issuedAt = body.readUInt32BE(51);
  const expiresAt = body.readUInt32BE(55);
  if (expiresAt <= nowEpochSec) {
    throw new Error('Offline release authorization expired.');
  }

  return {
    examId: bytes16ToUuid(body.subarray(3, 19)),
    centreId: bytes16ToUuid(body.subarray(19, 35)),
    releaseRequestId: bytes16ToUuid(body.subarray(35, 51)),
    issuedAt,
    expiresAt,
    nonceHex: body.subarray(59, 71).toString('hex'),
    paperVersionNumber: body.readUInt16BE(71),
  };
}

export function issueSignedCentreCredential(
  cert: OfflineCentreCredentialCert,
  privateKeyB64: string
): string {
  const certB64 = Buffer.from(canonicalize(cert), 'utf8').toString('base64url');
  const sigB64 = signEd25519Payload(cert, privateKeyB64);
  return `${certB64}.${sigB64}`;
}

export function verifySignedCentreCredentialOffline(
  signedCertToken: string,
  rawSecret: string,
  expectedCentreId: string,
  publicKeyB64: string,
  nowEpochSec = Math.floor(Date.now() / 1000)
): OfflineCentreCredentialCert {
  const parts = signedCertToken.split('.');
  if (parts.length !== 2) {
    throw new Error('Malformed centre offline credential certificate.');
  }
  const [certB64, sigB64] = parts as [string, string];
  const cert = JSON.parse(Buffer.from(certB64, 'base64url').toString('utf8')) as OfflineCentreCredentialCert;

  if (!verifyEd25519Payload(cert, sigB64, publicKeyB64)) {
    throw new Error('Invalid Ed25519 signature on centre offline credential.');
  }
  if (cert.centreId !== expectedCentreId) {
    throw new Error('Centre credential does not belong to this centre.');
  }
  if (cert.connectivityMode !== 'OFFLINE_CAPABLE') {
    throw new Error('Centre credential is not authorized for offline operation.');
  }
  if (cert.expiresAt <= nowEpochSec) {
    throw new Error('Centre credential has expired.');
  }

  const candidateHash = sha256Hex(rawSecret);
  const a = Buffer.from(candidateHash, 'hex');
  const b = Buffer.from(cert.secretSha256, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new Error('Centre credential secret mismatch.');
  }

  return cert;
}
