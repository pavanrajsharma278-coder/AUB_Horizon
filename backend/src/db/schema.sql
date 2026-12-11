PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS centres (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  location TEXT NOT NULL,
  connectivity_mode TEXT NOT NULL DEFAULT 'ONLINE' CHECK (connectivity_mode IN ('ONLINE', 'OFFLINE_CAPABLE')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  assigned_exam_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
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

CREATE TABLE IF NOT EXISTS student_profiles (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  registration_number TEXT NOT NULL UNIQUE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trustees (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE RESTRICT,
  slot_number INTEGER NOT NULL UNIQUE CHECK (slot_number BETWEEN 1 AND 5),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS examinations (
  id TEXT PRIMARY KEY,
  exam_code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  subject_name TEXT NOT NULL,
  scheduled_start TEXT NOT NULL,
  scheduled_end TEXT NOT NULL,
  duration_minutes INTEGER NOT NULL CHECK (duration_minutes > 0),
  status TEXT NOT NULL DEFAULT 'scheduled' CHECK (status IN ('draft', 'scheduled', 'active', 'closed')),
  rules_json TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exam_centres (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  conductor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL,
  UNIQUE(exam_id, centre_id)
);

CREATE TABLE IF NOT EXISTS student_exam_assignments (
  id TEXT PRIMARY KEY,
  student_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  attendance_status TEXT NOT NULL DEFAULT 'pending' CHECK (attendance_status IN ('pending', 'present', 'absent', 'flagged')),
  verified_by_conductor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  verified_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(student_user_id, exam_id)
);

CREATE TABLE IF NOT EXISTS question_papers (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL UNIQUE REFERENCES examinations(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS paper_versions (
  id TEXT PRIMARY KEY,
  paper_id TEXT NOT NULL REFERENCES question_papers(id) ON DELETE CASCADE,
  version_number INTEGER NOT NULL CHECK (version_number >= 1),
  storage_filename TEXT NOT NULL UNIQUE,
  content_iv_hex TEXT NOT NULL,
  content_auth_tag_hex TEXT NOT NULL,
  wrapped_dek_hex TEXT NOT NULL,
  dek_wrap_iv_hex TEXT NOT NULL,
  dek_wrap_tag_hex TEXT NOT NULL,
  plaintext_sha256 TEXT NOT NULL,
  ciphertext_sha256 TEXT NOT NULL DEFAULT '',
  lifecycle_state TEXT NOT NULL DEFAULT 'ENCRYPTED' CHECK (
    lifecycle_state IN (
      'DRAFT',
      'ENCRYPTED',
      'PENDING_APPROVAL',
      'APPROVED',
      'RELEASE_AUTHORIZED',
      'ACTIVE',
      'SUSPICIOUS',
      'LOCKDOWN',
      'UNDER_INVESTIGATION',
      'RECOVERY_PENDING',
      'REAUTHORIZED',
      'COMPLETED'
    )
  ),
  compromised_at TEXT,
  lockdown_incident_id TEXT,
  is_current INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  created_at TEXT NOT NULL,
  UNIQUE(paper_id, version_number)
);

CREATE TABLE IF NOT EXISTS release_requests (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  paper_sha256 TEXT NOT NULL,
  session_identifier TEXT NOT NULL,
  required_approvals INTEGER NOT NULL DEFAULT 3 CHECK (required_approvals >= 3),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'authorized', 'rejected', 'expired', 'invalidated')),
  expires_at TEXT NOT NULL,
  authorized_at TEXT,
  ed25519_release_signature TEXT,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trustee_votes (
  id TEXT PRIMARY KEY,
  release_request_id TEXT NOT NULL REFERENCES release_requests(id) ON DELETE RESTRICT,
  trustee_id TEXT NOT NULL REFERENCES trustees(id) ON DELETE RESTRICT,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  paper_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
  comment TEXT,
  voted_at TEXT NOT NULL,
  UNIQUE(release_request_id, trustee_id)
);

CREATE TRIGGER IF NOT EXISTS prevent_trustee_vote_update
BEFORE UPDATE ON trustee_votes
BEGIN
  SELECT RAISE(ABORT, 'trustee_votes records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_trustee_vote_delete
BEFORE DELETE ON trustee_votes
BEGIN
  SELECT RAISE(ABORT, 'trustee_votes records cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS otp_challenges (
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

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  centre_id TEXT,
  csrf_secret TEXT NOT NULL,
  otp_verified INTEGER NOT NULL DEFAULT 0 CHECK (otp_verified IN (0, 1)),
  mfa_verified INTEGER NOT NULL DEFAULT 0 CHECK (mfa_verified IN (0, 1)),
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  ip_address TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exam_access_tokens (
  jti TEXT PRIMARY KEY,
  student_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  use_count INTEGER NOT NULL DEFAULT 0,
  max_uses INTEGER NOT NULL DEFAULT 1,
  revoked_at TEXT,
  watermark_tag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exam_drafts (
  id TEXT PRIMARY KEY,
  student_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  started_at TEXT NOT NULL,
  server_deadline_at TEXT NOT NULL,
  answers_json TEXT NOT NULL DEFAULT '{}',
  marked_for_review_json TEXT NOT NULL DEFAULT '[]',
  current_question_index INTEGER NOT NULL DEFAULT 0,
  last_saved_at TEXT NOT NULL,
  UNIQUE(student_user_id, exam_id)
);

CREATE TABLE IF NOT EXISTS exam_submissions (
  id TEXT PRIMARY KEY,
  student_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  answers_json TEXT NOT NULL,
  submission_mode TEXT NOT NULL DEFAULT 'manual' CHECK (submission_mode IN ('manual', 'auto_expired')),
  receipt_sha256 TEXT NOT NULL DEFAULT '',
  submitted_at TEXT NOT NULL,
  UNIQUE(student_user_id, exam_id)
);

CREATE TRIGGER IF NOT EXISTS prevent_exam_submission_update
BEFORE UPDATE ON exam_submissions
BEGIN
  SELECT RAISE(ABORT, 'exam_submissions records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_exam_submission_delete
BEFORE DELETE ON exam_submissions
BEGIN
  SELECT RAISE(ABORT, 'exam_submissions records cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS suspicious_reports (
  id TEXT PRIMARY KEY,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  conductor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  student_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  description TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  timestamp TEXT NOT NULL,
  actor_user_id TEXT,
  actor_role TEXT,
  exam_id TEXT,
  centre_id TEXT,
  action TEXT NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
  metadata_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs are append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS system_policies (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_incidents (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL UNIQUE,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  exam_id TEXT REFERENCES examinations(id) ON DELETE SET NULL,
  paper_version_id TEXT REFERENCES paper_versions(id) ON DELETE SET NULL,
  actor_user_id TEXT,
  actor_role TEXT,
  session_id TEXT,
  source_metadata_json TEXT NOT NULL,
  detection_rule TEXT NOT NULL,
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  reason TEXT NOT NULL,
  containment_status TEXT NOT NULL CHECK (
    containment_status IN ('monitoring', 'restricted', 'lockdown_active', 'resolved')
  ),
  actions_taken_json TEXT NOT NULL,
  investigation_status TEXT NOT NULL DEFAULT 'open' CHECK (
    investigation_status IN ('open', 'investigating', 'recovery_pending', 'resolved', 'compromised_replaced')
  ),
  investigation_notes TEXT,
  investigation_outcome TEXT,
  investigated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_incident_delete
BEFORE DELETE ON security_incidents
BEGIN
  SELECT RAISE(ABORT, 'security_incidents forensic records cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS protect_incident_evidence_columns
BEFORE UPDATE ON security_incidents
WHEN NEW.incident_id != OLD.incident_id
   OR NEW.severity != OLD.severity
   OR NEW.detection_rule != OLD.detection_rule
   OR NEW.risk_score != OLD.risk_score
   OR NEW.reason != OLD.reason
   OR NEW.created_at != OLD.created_at
BEGIN
  SELECT RAISE(ABORT, 'Core forensic fields in security_incidents are immutable');
END;

CREATE TABLE IF NOT EXISTS incident_recovery_approvals (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES security_incidents(incident_id) ON DELETE RESTRICT,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE RESTRICT,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  trustee_id TEXT NOT NULL REFERENCES trustees(id) ON DELETE RESTRICT,
  decision TEXT NOT NULL CHECK (decision IN ('reauthorize', 'replace_compromised')),
  rationale TEXT,
  voted_at TEXT NOT NULL,
  UNIQUE(incident_id, trustee_id)
);

CREATE TRIGGER IF NOT EXISTS prevent_recovery_vote_update
BEFORE UPDATE ON incident_recovery_approvals
BEGIN
  SELECT RAISE(ABORT, 'incident_recovery_approvals are immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_recovery_vote_delete
BEFORE DELETE ON incident_recovery_approvals
BEGIN
  SELECT RAISE(ABORT, 'incident_recovery_approvals cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS security_notifications (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES security_incidents(incident_id) ON DELETE RESTRICT,
  channel TEXT NOT NULL CHECK (channel IN ('in_app', 'email', 'sms', 'security_team')),
  recipient_role TEXT NOT NULL,
  recipient_ref TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  summary TEXT NOT NULL,
  delivery_status TEXT NOT NULL CHECK (delivery_status IN ('delivered', 'queued', 'mock_dev', 'unconfigured', 'failed')),
  acknowledged_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_setup_tokens (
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

CREATE INDEX IF NOT EXISTS idx_setup_tokens_user_role ON password_setup_tokens(user_id, role, created_at);
CREATE INDEX IF NOT EXISTS idx_users_role_centre ON users(role, centre_id);
CREATE INDEX IF NOT EXISTS idx_otp_user_purpose ON otp_challenges(user_id, purpose, created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_release_exam_status ON release_requests(exam_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, result);
CREATE INDEX IF NOT EXISTS idx_incidents_exam_severity ON security_incidents(exam_id, severity, created_at);
CREATE INDEX IF NOT EXISTS idx_notifications_incident ON security_notifications(incident_id, channel);

-- ============================================================================
-- SCALABLE CENTRES, CREDENTIALS, QUESTION BANK, SETTERS & OFFLINE RELEASE
-- ============================================================================

CREATE TABLE IF NOT EXISTS centre_credentials (
  id TEXT PRIMARY KEY,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE CASCADE,
  secret_hash TEXT NOT NULL,
  secret_prefix TEXT NOT NULL,
  connectivity_mode TEXT NOT NULL CHECK (connectivity_mode IN ('ONLINE', 'OFFLINE_CAPABLE')),
  offline_cert_b64 TEXT,
  issued_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  revocation_reason TEXT
);

CREATE TABLE IF NOT EXISTS topics (
  id TEXT PRIMARY KEY,
  topic_number INTEGER NOT NULL UNIQUE CHECK (topic_number BETWEEN 1 AND 10),
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS question_setters (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  setter_code TEXT NOT NULL UNIQUE,
  subject_specialty TEXT NOT NULL,
  max_submissions INTEGER NOT NULL DEFAULT 75 CHECK (max_submissions = 75),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS question_bank (
  id TEXT PRIMARY KEY,
  question_code TEXT NOT NULL UNIQUE,
  topic_id TEXT NOT NULL REFERENCES topics(id) ON DELETE RESTRICT,
  setter_id TEXT NOT NULL REFERENCES question_setters(id) ON DELETE RESTRICT,
  question_text TEXT NOT NULL,
  option_a TEXT NOT NULL,
  option_b TEXT NOT NULL,
  option_c TEXT NOT NULL,
  option_d TEXT NOT NULL,
  correct_answer_enc TEXT NOT NULL,
  marks INTEGER NOT NULL DEFAULT 1 CHECK (marks = 1),
  difficulty TEXT NOT NULL CHECK (difficulty IN ('easy', 'medium', 'hard')),
  approval_status TEXT NOT NULL DEFAULT 'submitted' CHECK (
    approval_status IN ('submitted', 'approved', 'rejected', 'archived')
  ),
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at TEXT,
  review_notes TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS generated_papers (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  total_questions INTEGER NOT NULL CHECK (total_questions = 90),
  total_marks INTEGER NOT NULL CHECK (total_marks = 90),
  distinct_setters INTEGER NOT NULL CHECK (distinct_setters >= 15),
  validation_report_json TEXT NOT NULL,
  generated_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS generated_paper_questions (
  id TEXT PRIMARY KEY,
  generated_paper_id TEXT NOT NULL REFERENCES generated_papers(id) ON DELETE CASCADE,
  question_id TEXT NOT NULL REFERENCES question_bank(id) ON DELETE RESTRICT,
  topic_id TEXT NOT NULL REFERENCES topics(id) ON DELETE RESTRICT,
  setter_id TEXT NOT NULL REFERENCES question_setters(id) ON DELETE RESTRICT,
  marks INTEGER NOT NULL DEFAULT 1 CHECK (marks = 1),
  position_index INTEGER NOT NULL CHECK (position_index BETWEEN 1 AND 90),
  UNIQUE(generated_paper_id, question_id),
  UNIQUE(generated_paper_id, position_index)
);

CREATE TABLE IF NOT EXISTS offline_release_authorizations (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE RESTRICT,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  release_request_id TEXT NOT NULL REFERENCES release_requests(id) ON DELETE RESTRICT,
  paper_version_id TEXT NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  paper_version_number INTEGER NOT NULL,
  nonce_hex TEXT NOT NULL UNIQUE,
  payload_b64u TEXT NOT NULL,
  payload_bytes INTEGER NOT NULL CHECK (payload_bytes <= 200),
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  used_at TEXT,
  issued_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS offline_audit_sync (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  centre_id TEXT NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  exam_id TEXT NOT NULL REFERENCES examinations(id) ON DELETE RESTRICT,
  release_auth_id TEXT REFERENCES offline_release_authorizations(id) ON DELETE RESTRICT,
  nonce_hex TEXT NOT NULL,
  event_type TEXT NOT NULL,
  event_timestamp TEXT NOT NULL,
  event_payload_json TEXT NOT NULL,
  signature_b64u TEXT NOT NULL,
  sync_status TEXT NOT NULL CHECK (sync_status IN ('accepted', 'duplicate', 'conflict')),
  conflict_reason TEXT,
  synced_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_centres_mode_status ON centres(connectivity_mode, status);
CREATE INDEX IF NOT EXISTS idx_centre_creds_centre ON centre_credentials(centre_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_qbank_topic_status ON question_bank(topic_id, approval_status);
CREATE INDEX IF NOT EXISTS idx_qbank_setter ON question_bank(setter_id, approval_status);
CREATE INDEX IF NOT EXISTS idx_offline_auth_centre_exam ON offline_release_authorizations(centre_id, exam_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_offline_sync_centre ON offline_audit_sync(centre_id, sync_status);
CREATE INDEX IF NOT EXISTS idx_exam_drafts_deadline ON exam_drafts(server_deadline_at, exam_id);
CREATE INDEX IF NOT EXISTS idx_exam_submissions_student ON exam_submissions(student_user_id, submitted_at);
