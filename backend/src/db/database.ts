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
