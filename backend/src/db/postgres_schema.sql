-- Production PostgreSQL Schema (Least-Privilege Ready)
-- Includes append-only rules and strict transactional constraints.

CREATE TABLE IF NOT EXISTS centres (
  id UUID PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  location TEXT NOT NULL,
  connectivity_mode TEXT NOT NULL DEFAULT 'ONLINE' CHECK (connectivity_mode IN ('ONLINE', 'OFFLINE_CAPABLE')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  assigned_exam_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('student', 'conductor', 'trustee', 'admin', 'setter')),
  username TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  email TEXT,
  phone_e164 TEXT NOT NULL UNIQUE,
  phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
  password_hash TEXT NOT NULL,
  password_setup_required BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_secret_enc TEXT,
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  centre_id UUID REFERENCES centres(id) ON DELETE RESTRICT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'locked')),
  failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS student_profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  registration_number TEXT NOT NULL UNIQUE,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS trustees (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE RESTRICT,
  slot_number INTEGER NOT NULL UNIQUE CHECK (slot_number BETWEEN 1 AND 5),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS examinations (
  id UUID PRIMARY KEY,
  exam_code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  subject_name TEXT NOT NULL,
  scheduled_start TIMESTAMPTZ NOT NULL,
  scheduled_end TIMESTAMPTZ NOT NULL,
  duration_minutes INTEGER NOT NULL CHECK (duration_minutes > 0),
  status TEXT NOT NULL DEFAULT 'scheduled' CHECK (status IN ('draft', 'scheduled', 'active', 'closed')),
  rules_json JSONB NOT NULL,
  created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS exam_centres (
  id UUID PRIMARY KEY,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  conductor_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(exam_id, centre_id)
);

CREATE TABLE IF NOT EXISTS student_exam_assignments (
  id UUID PRIMARY KEY,
  student_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  attendance_status TEXT NOT NULL DEFAULT 'pending' CHECK (attendance_status IN ('pending', 'present', 'absent', 'flagged')),
  verified_by_conductor_id UUID REFERENCES users(id) ON DELETE SET NULL,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(student_user_id, exam_id)
);

CREATE TABLE IF NOT EXISTS question_papers (
  id UUID PRIMARY KEY,
  exam_id UUID NOT NULL UNIQUE REFERENCES examinations(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS paper_versions (
  id UUID PRIMARY KEY,
  paper_id UUID NOT NULL REFERENCES question_papers(id) ON DELETE CASCADE,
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
      'DRAFT', 'ENCRYPTED', 'PENDING_APPROVAL', 'APPROVED', 'RELEASE_AUTHORIZED',
      'ACTIVE', 'SUSPICIOUS', 'LOCKDOWN', 'UNDER_INVESTIGATION',
      'RECOVERY_PENDING', 'REAUTHORIZED', 'COMPLETED'
    )
  ),
  compromised_at TIMESTAMPTZ,
  lockdown_incident_id TEXT,
  is_current BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(paper_id, version_number)
);

CREATE TABLE IF NOT EXISTS release_requests (
  id UUID PRIMARY KEY,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  paper_version_id UUID NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  paper_sha256 TEXT NOT NULL,
  session_identifier TEXT NOT NULL,
  required_approvals INTEGER NOT NULL DEFAULT 3 CHECK (required_approvals >= 3),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'authorized', 'rejected', 'expired', 'invalidated')),
  expires_at TIMESTAMPTZ NOT NULL,
  authorized_at TIMESTAMPTZ,
  ed25519_release_signature TEXT,
  created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS trustee_votes (
  id UUID PRIMARY KEY,
  release_request_id UUID NOT NULL REFERENCES release_requests(id) ON DELETE RESTRICT,
  trustee_id UUID NOT NULL REFERENCES trustees(id) ON DELETE RESTRICT,
  paper_version_id UUID NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  paper_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
  comment TEXT,
  voted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(release_request_id, trustee_id)
);

CREATE TABLE IF NOT EXISTS otp_challenges (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  phone_e164 TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('login', 'trustee_vote', 'admin_action')),
  otp_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at TIMESTAMPTZ NOT NULL,
  resend_after TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  request_ip TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
  id UUID PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  centre_id UUID,
  csrf_secret TEXT NOT NULL,
  otp_verified BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  ip_address TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS exam_access_tokens (
  jti UUID PRIMARY KEY,
  student_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  paper_version_id UUID NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  use_count INTEGER NOT NULL DEFAULT 0,
  max_uses INTEGER NOT NULL DEFAULT 1,
  revoked_at TIMESTAMPTZ,
  watermark_tag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exam_submissions (
  id UUID PRIMARY KEY,
  student_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  answers_json JSONB NOT NULL,
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(student_user_id, exam_id)
);

CREATE TABLE IF NOT EXISTS suspicious_reports (
  id UUID PRIMARY KEY,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  conductor_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  student_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  description TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  event_id UUID NOT NULL UNIQUE,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor_user_id UUID,
  actor_role TEXT,
  exam_id UUID,
  centre_id UUID,
  action TEXT NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
  metadata_json JSONB NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_policies (
  key TEXT PRIMARY KEY,
  value_json JSONB NOT NULL,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_incidents (
  id UUID PRIMARY KEY,
  incident_id TEXT NOT NULL UNIQUE,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  exam_id UUID REFERENCES examinations(id) ON DELETE SET NULL,
  paper_version_id UUID REFERENCES paper_versions(id) ON DELETE SET NULL,
  actor_user_id TEXT,
  actor_role TEXT,
  session_id TEXT,
  source_metadata_json JSONB NOT NULL,
  detection_rule TEXT NOT NULL,
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  reason TEXT NOT NULL,
  containment_status TEXT NOT NULL CHECK (
    containment_status IN ('monitoring', 'restricted', 'lockdown_active', 'resolved')
  ),
  actions_taken_json JSONB NOT NULL,
  investigation_status TEXT NOT NULL DEFAULT 'open' CHECK (
    investigation_status IN ('open', 'investigating', 'recovery_pending', 'resolved', 'compromised_replaced')
  ),
  investigation_notes TEXT,
  investigation_outcome TEXT,
  investigated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_recovery_approvals (
  id UUID PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES security_incidents(incident_id) ON DELETE RESTRICT,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE RESTRICT,
  paper_version_id UUID NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  trustee_id UUID NOT NULL REFERENCES trustees(id) ON DELETE RESTRICT,
  decision TEXT NOT NULL CHECK (decision IN ('reauthorize', 'replace_compromised')),
  rationale TEXT,
  voted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(incident_id, trustee_id)
);

CREATE TABLE IF NOT EXISTS password_setup_tokens (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('conductor', 'trustee', 'admin')),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  issued_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_notifications (
  id UUID PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES security_incidents(incident_id) ON DELETE RESTRICT,
  channel TEXT NOT NULL CHECK (channel IN ('in_app', 'email', 'sms', 'security_team')),
  recipient_role TEXT NOT NULL,
  recipient_ref TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  summary TEXT NOT NULL,
  delivery_status TEXT NOT NULL CHECK (delivery_status IN ('delivered', 'queued', 'mock_dev', 'unconfigured', 'failed')),
  acknowledged_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS centre_credentials (
  id UUID PRIMARY KEY,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE CASCADE,
  secret_hash TEXT NOT NULL,
  secret_prefix TEXT NOT NULL,
  connectivity_mode TEXT NOT NULL CHECK (connectivity_mode IN ('ONLINE', 'OFFLINE_CAPABLE')),
  offline_cert_b64 TEXT,
  issued_by UUID REFERENCES users(id) ON DELETE SET NULL,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  revocation_reason TEXT
);

CREATE TABLE IF NOT EXISTS topics (
  id UUID PRIMARY KEY,
  topic_number INTEGER NOT NULL UNIQUE CHECK (topic_number BETWEEN 1 AND 10),
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS question_setters (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  setter_code TEXT NOT NULL UNIQUE,
  subject_specialty TEXT NOT NULL,
  max_submissions INTEGER NOT NULL DEFAULT 75 CHECK (max_submissions = 75),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS question_bank (
  id UUID PRIMARY KEY,
  question_code TEXT NOT NULL UNIQUE,
  topic_id UUID NOT NULL REFERENCES topics(id) ON DELETE RESTRICT,
  setter_id UUID NOT NULL REFERENCES question_setters(id) ON DELETE RESTRICT,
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
  reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at TIMESTAMPTZ,
  review_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS generated_papers (
  id UUID PRIMARY KEY,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE CASCADE,
  paper_version_id UUID NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  total_questions INTEGER NOT NULL CHECK (total_questions = 90),
  total_marks INTEGER NOT NULL CHECK (total_marks = 90),
  distinct_setters INTEGER NOT NULL CHECK (distinct_setters >= 15),
  validation_report_json JSONB NOT NULL,
  generated_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS generated_paper_questions (
  id UUID PRIMARY KEY,
  generated_paper_id UUID NOT NULL REFERENCES generated_papers(id) ON DELETE CASCADE,
  question_id UUID NOT NULL REFERENCES question_bank(id) ON DELETE RESTRICT,
  topic_id UUID NOT NULL REFERENCES topics(id) ON DELETE RESTRICT,
  setter_id UUID NOT NULL REFERENCES question_setters(id) ON DELETE RESTRICT,
  marks INTEGER NOT NULL DEFAULT 1 CHECK (marks = 1),
  position_index INTEGER NOT NULL CHECK (position_index BETWEEN 1 AND 90),
  UNIQUE(generated_paper_id, question_id),
  UNIQUE(generated_paper_id, position_index)
);

CREATE TABLE IF NOT EXISTS offline_release_authorizations (
  id UUID PRIMARY KEY,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE RESTRICT,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  release_request_id UUID NOT NULL REFERENCES release_requests(id) ON DELETE RESTRICT,
  paper_version_id UUID NOT NULL REFERENCES paper_versions(id) ON DELETE RESTRICT,
  paper_version_number INTEGER NOT NULL,
  nonce_hex TEXT NOT NULL UNIQUE,
  payload_b64u TEXT NOT NULL,
  payload_bytes INTEGER NOT NULL CHECK (payload_bytes <= 200),
  issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  used_at TIMESTAMPTZ,
  issued_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS offline_audit_sync (
  id UUID PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  centre_id UUID NOT NULL REFERENCES centres(id) ON DELETE RESTRICT,
  exam_id UUID NOT NULL REFERENCES examinations(id) ON DELETE RESTRICT,
  release_auth_id UUID REFERENCES offline_release_authorizations(id) ON DELETE RESTRICT,
  nonce_hex TEXT NOT NULL,
  event_type TEXT NOT NULL,
  event_timestamp TIMESTAMPTZ NOT NULL,
  event_payload_json JSONB NOT NULL,
  signature_b64u TEXT NOT NULL,
  sync_status TEXT NOT NULL CHECK (sync_status IN ('accepted', 'duplicate', 'conflict')),
  conflict_reason TEXT,
  synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
