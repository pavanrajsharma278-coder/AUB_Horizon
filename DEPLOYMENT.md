# Production Deployment, HTTPS Hosting & Trust Model Guide

## 1. Obtaining a Permanent Public HTTPS Link

This repository is configured for single-origin container deployment (`SERVE_FRONTEND=true`), where Express serves the compiled React frontend (`frontend/dist`), `/api/*`, and enforces `/storage` and `/api/papers` lockdowns behind TLS.

### Step A — Generate Fresh Cryptographic Secrets
Run once locally (never commit the output):

```bash
node -e "
const c = require('crypto');
const kp = c.generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  publicKeyEncoding: { type: 'spki', format: 'der' }
});
console.log('SESSION_SECRET=' + c.randomBytes(32).toString('hex'));
console.log('OTP_HMAC_SECRET=' + c.randomBytes(32).toString('hex'));
console.log('PAPER_KEK_HEX=' + c.randomBytes(32).toString('hex'));
console.log('MFA_ENC_KEY_HEX=' + c.randomBytes(32).toString('hex'));
console.log('ED25519_PRIVATE_KEY_B64=' + kp.privateKey.toString('base64'));
console.log('ED25519_PUBLIC_KEY_B64=' + kp.publicKey.toString('base64'));
"
```

### Step B — Option 1: Free Cloud Deployment (Render Blueprint)
1. Push this repository to GitHub/GitLab (`.gitignore` excludes `.env`, `*.sqlite`, and `*.enc`).
2. Create a new **Blueprint** on Render using [render.yaml](render.yaml) (`plan: free` — `$0/month`).
3. Paste the generated cryptographic keys from Step A (`PAPER_KEK_HEX`, `MFA_ENC_KEY_HEX`, `ED25519_PRIVATE_KEY_B64`, `ED25519_PUBLIC_KEY_B64`) and free-trial Twilio credentials (or set `SMS_PROVIDER=none` until configured). `FRONTEND_ORIGIN` automatically falls back to `RENDER_EXTERNAL_URL`.
4. Render provisions TLS automatically and gives you a permanent public `https://*.onrender.com` URL.
5. **Free-Tier Storage Note:** Render's `$0` free web service uses an ephemeral container filesystem (resetting local SQLite & `/app/storage` when the service sleeps after 15 minutes of inactivity). For persistent cloud storage across restarts, attach a paid disk or migrate runtime queries to managed PostgreSQL (`backend/src/db/postgres_schema.sql`).

### Step B — Option 2: Self-Hosted VPS with Docker + Nginx TLS
1. Place valid TLS certificates (`fullchain.pem` and `privkey.pem`, e.g., via Let's Encrypt) inside `deploy/certs/`.
2. Copy `.env.example` to `.env`, set `NODE_ENV=production`, `SERVE_FRONTEND=true`, `COOKIE_SECURE=true`, `FRONTEND_ORIGIN=https://exams.yourdomain.edu`, real SMS credentials, and the generated keys from Step A.
3. Run:
   ```bash
   docker compose up -d --build
   ```
   [deploy/nginx.conf](deploy/nginx.conf) enforces HTTPS (`301` redirect), TLS 1.2/1.3, HSTS, and edge blocking for `/storage`.

---

## 2. Local Development vs. Production HTTPS

- **Local Development (`NODE_ENV=development`)**:
  - Runs on `http://localhost:4000` (API) and `http://localhost:5173` (Vite UI) with `COOKIE_SECURE=false`.
  - `SMS_PROVIDER=mock` may be used locally and surfaces a clear development-only banner.
  - **Localhost HTTP is NOT equivalent to production security** and must never be exposed publicly without TLS and real SMS verification.

- **Production (`NODE_ENV=production`)**:
  - Runs behind a TLS-terminating reverse proxy with `trust proxy = 1`.
  - `COOKIE_SECURE=true` (`HttpOnly; Secure; SameSite=Lax`) and Helmet HSTS (`max-age=31536000; includeSubDomains`) are enabled.
  - `SMS_PROVIDER=mock` is **programmatically rejected at startup** in production; configure `twilio` or `webhook` (`https://`).

---

## 3. Real SMS & Alert Provider Configuration

### Twilio (`SMS_PROVIDER=twilio`)
```env
SMS_PROVIDER=twilio
TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
TWILIO_AUTH_TOKEN=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
TWILIO_FROM_NUMBER=+1XXXXXXXXXX
```

### HTTPS SMS Webhook (`SMS_PROVIDER=webhook`)
```env
SMS_PROVIDER=webhook
SMS_WEBHOOK_URL=https://sms-gateway.example.org/v1/send
SMS_WEBHOOK_AUTH_TOKEN=bearer_secret_here
```

### Security Alert Notifications (Optional)
```env
EMAIL_WEBHOOK_URL=https://mail-relay.example.org/v1/send
EMAIL_WEBHOOK_AUTH_TOKEN=bearer_secret_here
SECURITY_ALERT_EMAILS=security-ops@example.org
SECURITY_ALERT_PHONES=+15550001111
```

If SMS credentials are missing, the backend returns HTTP `503` with `smsMode: "unconfigured"` rather than simulating delivery.

---

## 4. Key Management & Trust Assumptions

1. **Key Separation**:
   - `PAPER_KEK_HEX` (256-bit Key Encryption Key) wraps per-paper random 256-bit DEKs via AES-256-GCM.
   - `ED25519_PRIVATE_KEY_B64` / `ED25519_PUBLIC_KEY_B64` sign release manifests and short-lived student exam access tokens.
   - Store production secrets in a dedicated KMS / HSM / Secret Manager rather than plaintext files on disk.

2. **Explicit Trust Boundaries**:
   - **Conductors** receive metadata and release/lockdown status only.
   - **Trustees** review metadata and SHA-256 paper digests without plaintext access; 3-of-5 independent approvals are enforced transactionally for both paper release and `LOCKDOWN` recovery.
   - **Administrators** govern schedules, centres, accounts, policies, and incident investigations without paper read/decrypt endpoints or quorum override capability.
   - **OS / Host Root Limitation**: Because the controlled release service decrypts paper payloads in server memory to watermark and serve them to verified students, a host-level root compromise could inspect process memory or injected KEKs.
   - **Client Watermarking Limitation**: Per-student forensic watermarks assist leak attribution after disclosure; they do not prevent physical camera photography or OS screenshots.

---

## 5. Production Checklist

- [ ] Provision PostgreSQL using `backend/src/db/postgres_schema.sql` with least-privilege DB roles (`INSERT`/`SELECT` on `audit_logs`, `trustee_votes`, and `incident_recovery_approvals`; no `UPDATE`/`DELETE`).
- [ ] Restrict database network access to private VPC/subnet only (`sslmode=require`).
- [ ] Generate fresh 256-bit keys and Ed25519 keypair in Secret Manager.
- [ ] Enable automated encrypted daily backups with tested point-in-time recovery.
- [ ] Forward `audit_logs` and `security_incidents` to an external SIEM.
