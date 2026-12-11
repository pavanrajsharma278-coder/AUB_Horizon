import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_OR_LOCAL_SCHEMA = path.join(__dirname, 'schema.sql');
const SRC_FALLBACK_SCHEMA = path.resolve(__dirname, '../../src/db/schema.sql');
const SCHEMA_PATH = fs.existsSync(DIST_OR_LOCAL_SCHEMA) ? DIST_OR_LOCAL_SCHEMA : SRC_FALLBACK_SCHEMA;

export type DbConnection = DatabaseSync;

export function openDatabase(sqlitePath: string): DatabaseSync {
  if (sqlitePath !== ':memory:') {
    fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
  }
  const db = new DatabaseSync(sqlitePath);
  db.exec('PRAGMA foreign_keys = ON;');
  if (sqlitePath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');
  return db;
}

export function applyMigrations(db: DatabaseSync): void {
  const existingTables = new Set(
    (
      db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all() as Array<{ name: string }>
    ).map((r) => r.name)
  );

  // Add new columns to pre-existing tables before schema.sql creates indexes on them
  if (existingTables.has('centres')) {
    const centreCols = new Set(
      (db.prepare('PRAGMA table_info(centres)').all() as Array<{ name: string }>).map((c) => c.name)
    );
    if (!centreCols.has('connectivity_mode')) {
      db.exec("ALTER TABLE centres ADD COLUMN connectivity_mode TEXT NOT NULL DEFAULT 'ONLINE';");
    }
    if (!centreCols.has('status')) {
      db.exec("ALTER TABLE centres ADD COLUMN status TEXT NOT NULL DEFAULT 'active';");
    }
    if (!centreCols.has('assigned_exam_id')) {
      db.exec('ALTER TABLE centres ADD COLUMN assigned_exam_id TEXT;');
    }
  }

  const sql = fs.readFileSync(SCHEMA_PATH, 'utf8');
  db.exec(sql);

  // Backwards-compatible column migrations for existing SQLite databases
  const cols = db.prepare('PRAGMA table_info(paper_versions)').all() as Array<{ name: string }>;
  const colNames = new Set(cols.map((c) => c.name));
  if (!colNames.has('ciphertext_sha256')) {
    db.exec("ALTER TABLE paper_versions ADD COLUMN ciphertext_sha256 TEXT NOT NULL DEFAULT '';");
  }
  if (!colNames.has('lifecycle_state')) {
    db.exec("ALTER TABLE paper_versions ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'ENCRYPTED';");
  }
  if (!colNames.has('compromised_at')) {
    db.exec('ALTER TABLE paper_versions ADD COLUMN compromised_at TEXT;');
  }
  if (!colNames.has('lockdown_incident_id')) {
    db.exec('ALTER TABLE paper_versions ADD COLUMN lockdown_incident_id TEXT;');
  }

  const userCols = db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>;
  const userColNames = new Set(userCols.map((c) => c.name));
  if (!userColNames.has('email')) {
    db.exec('ALTER TABLE users ADD COLUMN email TEXT;');
  }
  if (!userColNames.has('password_setup_required')) {
    db.exec('ALTER TABLE users ADD COLUMN password_setup_required INTEGER NOT NULL DEFAULT 0;');
  }

  const subCols = db.prepare('PRAGMA table_info(exam_submissions)').all() as Array<{ name: string }>;
  const subColNames = new Set(subCols.map((c) => c.name));
  if (!subColNames.has('submission_mode')) {
    db.exec("ALTER TABLE exam_submissions ADD COLUMN submission_mode TEXT NOT NULL DEFAULT 'manual';");
  }
  if (!subColNames.has('receipt_sha256')) {
    db.exec("ALTER TABLE exam_submissions ADD COLUMN receipt_sha256 TEXT NOT NULL DEFAULT '';");
  }

  // Upgrade password_setup_tokens CHECK constraint if 'setter' role is not yet permitted
  const setupTokensDdl = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'password_setup_tokens'")
    .get() as { sql: string } | undefined;
  if (setupTokensDdl && !setupTokensDdl.sql.includes("'setter'")) {
    db.exec('PRAGMA foreign_keys = OFF;');
    try {
      runInTransaction(db, () => {
        db.exec(`
          CREATE TABLE password_setup_tokens_migrated (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK (role IN ('conductor', 'trustee', 'admin', 'setter')),
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            issued_by TEXT,
            created_at TEXT NOT NULL
          );
          INSERT INTO password_setup_tokens_migrated
          SELECT id, user_id, role, token_hash, expires_at, used_at, failed_attempts, max_attempts, issued_by, created_at
          FROM password_setup_tokens;
          DROP TABLE password_setup_tokens;
          ALTER TABLE password_setup_tokens_migrated RENAME TO password_setup_tokens;
          CREATE INDEX IF NOT EXISTS idx_setup_tokens_user_role ON password_setup_tokens(user_id, role, created_at);
        `);
      });
    } finally {
      db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  // Upgrade otp_challenges CHECK constraint if 'password_reset' is not yet permitted
  const otpDdl = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'otp_challenges'")
    .get() as { sql: string } | undefined;
  if (otpDdl && !otpDdl.sql.includes("'password_reset'")) {
    db.exec('PRAGMA foreign_keys = OFF;');
    try {
      runInTransaction(db, () => {
        db.exec(`
          CREATE TABLE otp_challenges_migrated (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            phone_e164 TEXT NOT NULL,
            purpose TEXT NOT NULL CHECK (purpose IN ('login', 'trustee_vote', 'admin_action', 'password_reset', 'registration')),
            otp_hash TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            expires_at TEXT NOT NULL,
            resend_after TEXT NOT NULL,
            consumed_at TEXT,
            request_ip TEXT NOT NULL,
            created_at TEXT NOT NULL
          );
          INSERT INTO otp_challenges_migrated
          SELECT id, user_id, phone_e164, purpose, otp_hash, attempts, max_attempts, expires_at, resend_after, consumed_at, request_ip, created_at
          FROM otp_challenges;
          DROP TABLE otp_challenges;
          ALTER TABLE otp_challenges_migrated RENAME TO otp_challenges;
          CREATE INDEX IF NOT EXISTS idx_otp_user_purpose ON otp_challenges(user_id, purpose, created_at);
        `);
      });
    } finally {
      db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  // Upgrade existing users table CHECK constraint if 'setter' role is not yet permitted
  const usersDdl = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'")
    .get() as { sql: string } | undefined;
  if (usersDdl && !usersDdl.sql.includes("'setter'")) {
    db.exec('PRAGMA foreign_keys = OFF;');
    try {
      runInTransaction(db, () => {
        db.exec(`
          CREATE TABLE users_migrated (
            id TEXT PRIMARY KEY,
            role TEXT NOT NULL CHECK (role IN ('student', 'conductor', 'trustee', 'admin', 'setter')),
            username TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            email TEXT,
            phone_e164 TEXT NOT NULL UNIQUE,
            phone_verified INTEGER NOT NULL DEFAULT 0 CHECK (phone_verified IN (0, 1)),
            password_hash TEXT NOT NULL,
            password_setup_required INTEGER NOT NULL DEFAULT 0 CHECK (password_setup_required IN (0, 1)),
            mfa_secret_enc TEXT,
            mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
            centre_id TEXT REFERENCES centres(id) ON DELETE RESTRICT,
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'locked')),
            failed_login_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
          );
          INSERT INTO users_migrated (
            id, role, username, full_name, email, phone_e164, phone_verified,
            password_hash, password_setup_required, mfa_secret_enc, mfa_enabled,
            centre_id, status, failed_login_attempts, locked_until, created_at, updated_at
          )
          SELECT
            id, role, username, full_name, email, phone_e164, phone_verified,
            password_hash, password_setup_required, mfa_secret_enc, mfa_enabled,
            centre_id, status, failed_login_attempts, locked_until, created_at, updated_at
          FROM users;
          DROP TABLE users;
          ALTER TABLE users_migrated RENAME TO users;
          CREATE INDEX IF NOT EXISTS idx_users_role_centre ON users(role, centre_id);
        `);
      });
    } finally {
      db.exec('PRAGMA foreign_keys = ON;');
    }
  }
}

/**
 * Executes a callback inside an IMMEDIATE SQLite transaction to serialize writers
 * and eliminate TOCTOU race conditions (e.g., concurrent trustee approvals or OTP verification).
 */
export function runInTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE;');
  try {
    const result = fn();
    db.exec('COMMIT;');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // Ignore rollback errors if connection already rolled back
    }
    throw err;
  }
}
