import React, { useEffect, useState } from 'react';
import { Activity, EyeOff, LockKeyhole, ShieldAlert } from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge } from '../components/PortalShell.tsx';

interface AdminDashboard {
  stats: {
    totalStudents: number;
    activeExams: number;
    totalCentres: number;
    activeTrustees: number;
  };
  systemHealth: {
    status: string;
    environment: string;
    smsProvider: string;
    smsConfigured: boolean;
    auditChainValid: boolean;
    auditTotalRecords: number;
  };
  otpPolicy: {
    ttlSeconds: number;
    maxAttempts: number;
    resendCooldownSeconds: number;
    maxSendsPer15Min: number;
  };
  centres: Array<{ id: string; code: string; name: string; location: string }>;
  exams: Array<{
    id: string;
    exam_code: string;
    title: string;
    subject_name: string;
    status: string;
    current_paper_version: number | null;
    paper_lifecycle_state?: string | null;
    lockdown_incident_id?: string | null;
  }>;
  conductors: Array<{ id: string; username: string; full_name: string; centre_code: string | null }>;
  students: Array<{ id: string; full_name: string; registration_number: string; centre_code: string }>;
  trustees: Array<{
    id: string;
    slot_number: number;
    trustee_status: string;
    username: string;
    full_name: string;
    mfa_enabled: number;
  }>;
  releaseRequests: Array<{
    id: string;
    exam_code: string;
    exam_title: string;
    status: string;
    approve_count: number;
    required_approvals: number;
    session_identifier: string;
  }>;
  securityAlerts: Array<{
    event_id: string;
    timestamp: string;
    actor_role: string | null;
    action: string;
    result: string;
    metadata_json: string;
  }>;
}

export function AdminPortal({ onBack }: { onBack: () => void }) {
  const [stage, setStage] = useState<'login' | 'initial_setup' | 'mfa' | 'dashboard'>('login');
  const [tab, setTab] = useState<
    'overview' | 'incidents' | 'operations' | 'centres_offline' | 'qbank' | 'users' | 'audit'
  >('overview');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [initialSetupAvailable, setInitialSetupAvailable] = useState(false);
  const [setupForm, setSetupForm] = useState({
    adminId: '',
    email: '',
    phone: '',
    bootstrapSecret: '',
    newPassword: '',
    confirmPassword: '',
  });
  const [provisionedMfaSecret, setProvisionedMfaSecret] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [dashboard, setDashboard] = useState<AdminDashboard | null>(null);
  const [incidents, setIncidents] = useState<
    Array<{
      incident_id: string;
      severity: string;
      exam_code: string | null;
      paper_version_number: number | null;
      paper_lifecycle_state: string | null;
      actor_user_id: string | null;
      actor_role: string | null;
      session_id: string | null;
      detection_rule: string;
      risk_score: number;
      reason: string;
      containment_status: string;
      actions_taken_json: string;
      investigation_status: string;
      reauth_votes: number;
      replace_votes: number;
      created_at: string;
    }>
  >([]);
  const [lockdownForm, setLockdownForm] = useState({ examId: '', reason: '' });
  const [investigationNotes, setInvestigationNotes] = useState<Record<string, string>>({});
  const [scanResults, setScanResults] = useState<
    Array<{
      examId: string;
      examCode?: string;
      title?: string;
      versionNumber?: number;
      lifecycleState?: string;
      valid: boolean;
      reason?: string;
      incidentId?: string;
    }>
  >([]);
  const [detectQuery, setDetectQuery] = useState('');
  const [triggerLockdownOnMatch, setTriggerLockdownOnMatch] = useState(false);
  const [detectResult, setDetectResult] = useState<{
    matched: boolean;
    matchType: string;
    watermarkTag?: string;
    sha256?: string;
    checkedSha256?: string;
    lockdownTriggered?: boolean;
    lockdownIncidentId?: string | null;
    attribution?: {
      studentName: string;
      registrationNumber: string;
      centreCode: string;
      centreName: string;
      examCode: string;
      examTitle: string;
      versionNumber: number;
      lifecycleState: string;
      issuedAt: string;
      useCount: number;
    };
    examination?: {
      examCode: string;
      examTitle: string;
      versionNumber: number;
      lifecycleState: string;
    };
  } | null>(null);
  const [auditLogs, setAuditLogs] = useState<
    Array<{ id: number; timestamp: string; actor_role: string | null; action: string; result: string; entry_hash: string }>
  >([]);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [centreForm, setCentreForm] = useState({ code: '', name: '', location: '' });
  const [releaseForm, setReleaseForm] = useState({ examId: '', sessionIdentifier: '' });
  const [policyForm, setPolicyForm] = useState({
    ttlSeconds: 300,
    maxAttempts: 5,
    resendCooldownSeconds: 30,
  });

  const [centreSummary, setCentreSummary] = useState<{
    totalCentres: number;
    maxCentres: number;
    onlineCentres: number;
    offlineCapableCentres: number;
    targetOfflineCapableCentres: number;
    activeCentres: number;
    suspendedCentres: number;
    is500CentreSplitCompliant: boolean;
  } | null>(null);
  const [managedCentres, setManagedCentres] = useState<
    Array<{
      id: string;
      code: string;
      name: string;
      location: string;
      connectivity_mode: 'ONLINE' | 'OFFLINE_CAPABLE';
      status: 'active' | 'suspended';
      assigned_exam_id: string | null;
    }>
  >([]);
  const [centreCreds, setCentreCreds] = useState<
    Array<{
      id: string;
      centre_code: string;
      secret_prefix: string;
      connectivity_mode: string;
      expires_at: string;
      revoked_at: string | null;
      has_offline_cert: number;
    }>
  >([]);
  const [issuedCredSecret, setIssuedCredSecret] = useState<{
    centreCode: string;
    credentialId: string;
    rawSecret: string;
    offlineCertB64: string | null;
  } | null>(null);
  const [offlineAuths, setOfflineAuths] = useState<
    Array<{
      id: string;
      exam_code: string;
      centre_code: string;
      paper_version_number: number;
      payload_bytes: number;
      expires_at: string;
      revoked_at: string | null;
      used_at: string | null;
    }>
  >([]);
  const [offlineSyncEvents, setOfflineSyncEvents] = useState<
    Array<{
      event_id: string;
      centre_code: string;
      event_type: string;
      sync_status: string;
      conflict_reason: string | null;
      synced_at: string;
    }>
  >([]);
  const [issuedOfflinePayload, setIssuedOfflinePayload] = useState<{
    centreCode: string;
    payloadB64u: string;
    rawBytesLength: number;
    serializedBytesLength: number;
  } | null>(null);
  const [offlineIssueForm, setOfflineIssueForm] = useState({ examId: '', centreId: '' });

  const [qbOverview, setQbOverview] = useState<{
    topicsCount: number;
    maxTopics: number;
    settersCount: number;
    maxSetters: number;
    maxSubmissionsPerSetter: number;
    maxTotalCapacity: number;
    totalSubmissions: number;
    submittedCount: number;
    approvedCount: number;
    rejectedCount: number;
    archivedCount: number;
    minApprovedBankTarget: number;
    isApprovedBankTargetMet: boolean;
    topicsBreakdown: Array<{ topicId: string; topicNumber: number; code: string; name: string; total: number; approved: number }>;
  } | null>(null);
  const [settersList, setSettersList] = useState<
    Array<{
      setter_id: string;
      setter_code: string;
      username: string;
      full_name: string;
      subject_specialty: string;
      status: string;
      total_submissions: number;
      approved_count: number;
    }>
  >([]);
  const [bankQuestions, setBankQuestions] = useState<
    Array<{
      id: string;
      question_code: string;
      topic_code: string;
      setter_code: string;
      question_text: string;
      difficulty: string;
      approval_status: string;
    }>
  >([]);
  const [setterForm, setSetterForm] = useState({
    username: '',
    fullName: '',
    phone: '',
    password: '',
    setterCode: '',
    subjectSpecialty: '',
  });
  const [genExamId, setGenExamId] = useState('');
  const [genReport, setGenReport] = useState<{
    totalQuestions: number;
    totalMarks: number;
    distinctTopics: number;
    distinctSetters: number;
    maxQuestionsByAnySetter: number;
    valid: boolean;
    paperVersionId: string;
    versionNumber: number;
    questionsPerTopic: Record<string, number>;
  } | null>(null);

  async function loadScalePanels() {
    const [ctrRes, credRes, offRes, qbRes, setRes, qRes] = await Promise.all([
      apiRequest<{ summary: NonNullable<typeof centreSummary>; centres: typeof managedCentres }>('/api/admin/centres?limit=100'),
      apiRequest<{ credentials: typeof centreCreds }>('/api/admin/centre-credentials'),
      apiRequest<{ authorizations: typeof offlineAuths; syncedEvents: typeof offlineSyncEvents }>('/api/admin/offline-releases'),
      apiRequest<NonNullable<typeof qbOverview>>('/api/admin/question-bank/overview'),
      apiRequest<{ setters: typeof settersList }>('/api/admin/setters'),
      apiRequest<{ questions: typeof bankQuestions }>('/api/admin/questions?limit=50'),
    ]);
    setCentreSummary(ctrRes.summary);
    setManagedCentres(ctrRes.centres);
    setCentreCreds(credRes.credentials);
    setOfflineAuths(offRes.authorizations);
    setOfflineSyncEvents(offRes.syncedEvents);
    setQbOverview(qbRes);
    setSettersList(setRes.setters);
    setBankQuestions(qRes.questions);
    const firstOffline = ctrRes.centres.find((c) => c.connectivity_mode === 'OFFLINE_CAPABLE');
    setOfflineIssueForm((prev) => ({
      examId: prev.examId || '',
      centreId: prev.centreId || firstOffline?.id || '',
    }));
  }

  async function loadDashboard() {
    const data = await apiRequest<AdminDashboard>('/api/admin/dashboard');
    setDashboard(data);
    setPolicyForm({
      ttlSeconds: data.otpPolicy.ttlSeconds,
      maxAttempts: data.otpPolicy.maxAttempts,
      resendCooldownSeconds: data.otpPolicy.resendCooldownSeconds,
    });
    setReleaseForm((prev) => ({
      ...prev,
      examId: prev.examId || data.exams[0]?.id || '',
    }));
    setLockdownForm((prev) => ({
      ...prev,
      examId: prev.examId || data.exams[0]?.id || '',
    }));
    setGenExamId((prev) => prev || data.exams[0]?.id || '');
    setOfflineIssueForm((prev) => ({ ...prev, examId: prev.examId || data.exams[0]?.id || '' }));
    const [auditRes, incRes] = await Promise.all([
      apiRequest<{
        logs: Array<{ id: number; timestamp: string; actor_role: string | null; action: string; result: string; entry_hash: string }>;
      }>('/api/admin/audit-logs?limit=40'),
      apiRequest<{ incidents: typeof incidents }>('/api/admin/security/incidents'),
    ]);
    setAuditLogs(auditRes.logs);
    setIncidents(incRes.incidents);
    await loadScalePanels().catch(() => {});
    setStage('dashboard');
  }

  useEffect(() => {
    apiRequest<{ initialSetupAvailable: boolean }>('/api/auth/admin/setup-status')
      .then((s) => setInitialSetupAvailable(s.initialSetupAvailable))
      .catch(() => setInitialSetupAvailable(false));

    apiRequest<{ role: string; mfaVerified: boolean }>('/api/auth/me')
      .then((me) => {
        if (me.role === 'admin' && me.mfaVerified) loadDashboard();
      })
      .catch(() => {});
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ stage: string }>('/api/auth/admin/login', {
        method: 'POST',
        body: { identifier, password },
      });
      if (res.stage === 'mfa_required') setStage('mfa');
      else await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Login failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyMfa(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await apiRequest('/api/auth/admin/verify-mfa', { method: 'POST', body: { totpCode } });
      setTotpCode('');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'MFA verification failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateCentre(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      await apiRequest('/api/admin/centres', { method: 'POST', body: centreForm });
      setCentreForm({ code: '', name: '', location: '' });
      setInfo('Examination centre registered.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create centre.');
    }
  }

  async function handleCreateReleaseRequest(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      await apiRequest('/api/admin/release-requests', {
        method: 'POST',
        body: { examId: releaseForm.examId, sessionIdentifier: releaseForm.sessionIdentifier },
      });
      setReleaseForm((p) => ({ ...p, sessionIdentifier: '' }));
      setInfo('Release request issued to the 5 independent trustees.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create release request.');
    }
  }

  async function handleToggleTrustee(trusteeId: string, nextStatus: 'active' | 'suspended') {
    setError(null);
    setInfo(null);
    try {
      await apiRequest(`/api/admin/trustees/${trusteeId}/status`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      setInfo(`Trustee status updated to '${nextStatus}'.`);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Update failed.');
    }
  }

  async function handlePolicyUpdate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      await apiRequest('/api/admin/policies/otp', { method: 'PUT', body: policyForm });
      setInfo('OTP security policy saved.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update OTP policy.');
    }
  }

  async function handleIntegrityScan() {
    setError(null);
    setInfo(null);
    try {
      const res = await apiRequest<{
        scanned: number;
        results: Array<{
          examId: string;
          examCode?: string;
          title?: string;
          versionNumber?: number;
          lifecycleState?: string;
          valid: boolean;
          reason?: string;
          incidentId?: string;
        }>;
      }>('/api/admin/security/integrity-scan', { method: 'POST', body: {} });
      setScanResults(res.results);
      const failed = res.results.filter((r) => !r.valid).length;
      setInfo(
        failed > 0
          ? `Integrity scan detected ${failed} compromised paper(s) and triggered emergency lockdown.`
          : `Integrity scan verified ${res.scanned} active encrypted paper(s) with zero tampering.`
      );
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Integrity scan failed.');
    }
  }

  async function handleDetectPaper(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const res = await apiRequest<NonNullable<typeof detectResult>>('/api/admin/security/detect-paper', {
        method: 'POST',
        body: { query: detectQuery, triggerLockdownOnMatch },
      });
      setDetectResult(res);
      if (res.lockdownTriggered) {
        setInfo(`Paper match confirmed and Emergency Lockdown activated (${res.lockdownIncidentId}).`);
        await loadDashboard();
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Paper detection check failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleComputeFileFingerprint(file?: File) {
    if (!file) return;
    const buffer = await file.arrayBuffer();
    const digest = await window.crypto.subtle.digest('SHA-256', buffer);
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    setDetectQuery(hex);
    setInfo(`Computed local SHA-256 fingerprint for ${file.name}. Click Detect Paper to check.`);
  }

  async function handleManualLockdown(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      const res = await apiRequest<{ incidentId: string }>('/api/admin/security/lockdown', {
        method: 'POST',
        body: lockdownForm,
      });
      setLockdownForm((p) => ({ ...p, reason: '' }));
      setInfo(`Emergency lockdown activated (${res.incidentId}). Recovery requires 3-of-5 trustee approval.`);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Lockdown failed.');
    }
  }

  async function handleStartInvestigation(incidentId: string) {
    setError(null);
    setInfo(null);
    try {
      await apiRequest(`/api/admin/security/incidents/${incidentId}/investigate`, {
        method: 'POST',
        body: { notes: investigationNotes[incidentId] || 'Forensic investigation initiated by administrator.' },
      });
      setInfo(`Investigation opened for ${incidentId}.`);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to start investigation.');
    }
  }

  async function handleRequestRecovery(incidentId: string) {
    setError(null);
    setInfo(null);
    try {
      await apiRequest(`/api/admin/security/incidents/${incidentId}/request-recovery`, {
        method: 'POST',
        body: {
          outcomeSummary:
            investigationNotes[incidentId] || 'Investigation documented; submitted for 3-of-5 trustee recovery quorum.',
        },
      });
      setInfo(`Recovery request for ${incidentId} sent to trustees. 3-of-5 trustee approval required to unlock.`);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to submit recovery request.');
    }
  }

  async function handleInitialAdminSetup(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (setupForm.newPassword !== setupForm.confirmPassword) {
      setError('Password and confirmation do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest<{ adminId: string; mfaSecret: string }>('/api/auth/admin/initial-setup', {
        method: 'POST',
        body: {
          adminId: setupForm.adminId,
          email: setupForm.email,
          phone: setupForm.phone.trim() || undefined,
          bootstrapSecret: setupForm.bootstrapSecret,
          newPassword: setupForm.newPassword,
          confirmPassword: setupForm.confirmPassword,
        },
      });
      setInitialSetupAvailable(false);
      setProvisionedMfaSecret(res.mfaSecret);
      setIdentifier(res.adminId);
      setPassword('');
      setSetupForm({
        adminId: '',
        email: '',
        phone: '',
        bootstrapSecret: '',
        newPassword: '',
        confirmPassword: '',
      });
      setStage('login');
      setInfo('Initial administrator created and initial setup permanently disabled. Sign in below.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Initial administrator setup failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    setCsrfToken(null);
    setDashboard(null);
    setStage('login');
  }

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Administrator Governance Console"
      userLabel={dashboard ? 'Chief Exam Controller' : undefined}
      onBack={stage !== 'dashboard' ? onBack : undefined}
      onLogout={stage === 'dashboard' ? handleLogout : undefined}
    >
      {error && (
        <div className="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}
      {info && (
        <div className="mb-6 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {info}
        </div>
      )}

      {stage === 'login' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <h1 className="mb-1 text-lg font-semibold">Administrator Sign In</h1>
          <p className="mb-5 text-xs text-stone-500">
            Governance access only. Administrators cannot read question papers or bypass trustee quorum.
          </p>
          {provisionedMfaSecret && (
            <div className="mb-4 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              <strong>Save your Authenticator TOTP Secret now:</strong>{' '}
              <span className="font-mono font-bold">{provisionedMfaSecret}</span>
            </div>
          )}
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-stone-700">Administrator ID</label>
              <input
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="admin.root"
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-stone-700">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
            >
              Continue to Authenticator MFA
            </button>
          </form>
          {initialSetupAvailable && (
            <div className="mt-4 border-t border-stone-100 pt-4 text-center">
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setInfo(null);
                  setStage('initial_setup');
                }}
                className="text-xs font-medium text-stone-700 underline underline-offset-4 hover:text-stone-900"
              >
                First time here? Set up initial administrator
              </button>
            </div>
          )}
        </div>
      )}

      {stage === 'initial_setup' && initialSetupAvailable && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <h1 className="mb-1 text-lg font-semibold">Initial Administrator Setup</h1>
          <p className="mb-5 text-xs text-stone-500">
            One-time setup protected by the server bootstrap secret. Disabled permanently once completed.
          </p>
          <form onSubmit={handleInitialAdminSetup} className="space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Administrator ID</label>
              <input
                type="text"
                required
                value={setupForm.adminId}
                onChange={(e) => setSetupForm({ ...setupForm, adminId: e.target.value })}
                placeholder="admin.root"
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Registered Email</label>
              <input
                type="email"
                required
                value={setupForm.email}
                onChange={(e) => setSetupForm({ ...setupForm, email: e.target.value })}
                placeholder="admin@institution.edu"
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Mobile Number (Optional, E.164)</label>
              <input
                type="text"
                value={setupForm.phone}
                onChange={(e) => setSetupForm({ ...setupForm, phone: e.target.value })}
                placeholder="+919900000001"
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Server Bootstrap Secret</label>
              <input
                type="password"
                required
                value={setupForm.bootstrapSecret}
                onChange={(e) => setSetupForm({ ...setupForm, bootstrapSecret: e.target.value })}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 font-mono text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Password (min 10 chars)</label>
              <input
                type="password"
                required
                minLength={10}
                value={setupForm.newPassword}
                onChange={(e) => setSetupForm({ ...setupForm, newPassword: e.target.value })}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Confirm Password</label>
              <input
                type="password"
                required
                minLength={10}
                value={setupForm.confirmPassword}
                onChange={(e) => setSetupForm({ ...setupForm, confirmPassword: e.target.value })}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
            >
              {busy ? 'Creating Administrator...' : 'Complete Initial Setup'}
            </button>
          </form>
          <div className="mt-4 border-t border-stone-100 pt-4 text-center">
            <button
              type="button"
              onClick={() => {
                setError(null);
                setStage('login');
              }}
              className="text-xs font-medium text-stone-600 hover:text-stone-900"
            >
              Back to Administrator Sign In
            </button>
          </div>
        </div>
      )}

      {stage === 'mfa' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <div className="mb-3 flex items-center gap-2">
            <LockKeyhole className="h-5 w-5 text-stone-700" />
            <h2 className="text-base font-semibold">Administrator TOTP MFA</h2>
          </div>
          <form onSubmit={handleVerifyMfa} className="space-y-4">
            <input
              type="text"
              inputMode="numeric"
              pattern="\d{6}"
              maxLength={6}
              required
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="6-digit TOTP"
              className="w-full rounded-lg border border-stone-300 px-3 py-2.5 text-center font-mono text-lg tracking-widest outline-none focus:border-stone-900"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-stone-800"
            >
              Verify & Enter Console
            </button>
          </form>
        </div>
      )}

      {stage === 'dashboard' && dashboard && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-stone-200 bg-white px-5 py-3.5 text-xs">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-emerald-700" />
              <span>
                System Health: <strong>{dashboard.systemHealth.status}</strong> · Audit Hash Chain:{' '}
                <strong>{dashboard.systemHealth.auditChainValid ? 'Verified' : 'INVALID'}</strong> (
                {dashboard.systemHealth.auditTotalRecords} records) · SMS Provider:{' '}
                <strong>{dashboard.systemHealth.smsProvider}</strong>
              </span>
            </div>
            <div className="flex items-center gap-1.5 text-stone-600">
              <EyeOff className="h-3.5 w-3.5" />
              Zero Plaintext Paper Access Enforced
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            {[
              { label: 'Total Students', val: dashboard.stats.totalStudents },
              { label: 'Active Exams', val: dashboard.stats.activeExams },
              { label: 'Registered Centres', val: dashboard.stats.totalCentres },
              { label: 'Active Trustees', val: `${dashboard.stats.activeTrustees} / 5` },
            ].map((item) => (
              <div key={item.label} className="rounded-2xl border border-stone-200 bg-white p-5">
                <div className="text-xs text-stone-500">{item.label}</div>
                <div className="mt-1 text-2xl font-semibold tracking-tight">{item.val}</div>
              </div>
            ))}
          </div>

          {incidents.some((i) => i.containment_status === 'lockdown_active') && (
            <div className="rounded-2xl border border-red-300 bg-red-50 px-5 py-4 text-sm text-red-900">
              <strong>EMERGENCY LOCKDOWN ACTIVE:</strong> One or more question papers are locked under critical
              security containment. Encrypted files and forensic logs are preserved; unlocking requires documented
              investigation and 3-of-5 independent trustee recovery approval.
            </div>
          )}

          <div className="flex gap-2 border-b border-stone-200 overflow-x-auto">
            {(
              [
                ['overview', 'Alerts & Releases'],
                ['incidents', `Lockdown & Incidents (${incidents.length})`],
                ['operations', 'Centres & Release Requests'],
                ['centres_offline', '500 Centres & Offline'],
                ['qbank', 'Question Bank & Paper Gen'],
                ['users', 'Trustees & Directory'],
                ['audit', 'Policies & Audit Trail'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`px-3 py-2.5 text-sm font-medium transition-colors ${
                  tab === id ? 'border-b-2 border-stone-900 text-stone-900' : 'text-stone-500 hover:text-stone-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {tab === 'overview' && (
            <div className="grid gap-6 md:grid-cols-2">
              <div className="rounded-2xl border border-stone-200 bg-white p-6">
                <h2 className="mb-3 text-base font-semibold">Release Requests</h2>
                <div className="space-y-3">
                  {dashboard.releaseRequests.map((rr) => (
                    <div key={rr.id} className="rounded-xl border border-stone-200 p-3.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold">{rr.exam_code}</span>
                        <StatusBadge
                          tone={
                            rr.status === 'authorized' ? 'success' : rr.status === 'pending' ? 'warning' : 'danger'
                          }
                        >
                          {rr.status} ({rr.approve_count}/{rr.required_approvals})
                        </StatusBadge>
                      </div>
                      <div className="mt-1 text-stone-700">{rr.exam_title}</div>
                      <div className="mt-0.5 text-stone-400">Session: {rr.session_identifier}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-2xl border border-stone-200 bg-white p-6">
                <div className="mb-3 flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-amber-700" />
                  <h2 className="text-base font-semibold">Recent Security Alerts</h2>
                </div>
                {dashboard.securityAlerts.length === 0 ? (
                  <p className="text-sm text-stone-500">No security denials recorded.</p>
                ) : (
                  <div className="space-y-2.5">
                    {dashboard.securityAlerts.slice(0, 10).map((al) => (
                      <div key={al.event_id} className="rounded-xl border border-stone-200 p-3 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold text-stone-900">{al.action}</span>
                          <StatusBadge tone="danger">{al.result}</StatusBadge>
                        </div>
                        <div className="mt-1 text-stone-500">
                          Role: {al.actor_role ?? 'anonymous'} · {new Date(al.timestamp).toLocaleString()}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'incidents' && (
            <div className="space-y-6">
              <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-4">
                <div>
                  <h2 className="text-base font-semibold">Paper Detection &amp; Leak Forensics</h2>
                  <p className="mt-1 text-xs text-stone-600">
                    Detect whether a suspected leaked copy matches a sealed examination paper (via SHA-256 fingerprint)
                    or trace a leaked forensic watermark / question code (e.g. <span className="font-mono">WM-TAG</span>{' '}
                    or <span className="font-mono">TAG-Q1</span>) back to the candidate &amp; centre without exposing
                    stored plaintext.
                  </p>
                </div>

                <form onSubmit={handleDetectPaper} className="space-y-3">
                  <div className="grid gap-3 md:grid-cols-3">
                    <div className="md:col-span-2">
                      <label className="mb-1 block text-xs font-medium text-stone-700">
                        Forensic Watermark Tag, Question Code, SHA-256 Hash, or Suspected Text
                      </label>
                      <input
                        type="text"
                        required
                        minLength={4}
                        value={detectQuery}
                        onChange={(e) => setDetectQuery(e.target.value)}
                        placeholder="e.g. 9F4A12C8E301B7D2-Q1 or 64-char SHA-256 digest"
                        className="w-full rounded-lg border border-stone-300 px-3 py-2 font-mono text-xs outline-none focus:border-stone-900"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-stone-700">
                        Or Hash Local File (Browser-Side)
                      </label>
                      <input
                        type="file"
                        onChange={(e) => handleComputeFileFingerprint(e.target.files?.[0])}
                        className="w-full rounded-lg border border-stone-300 px-2.5 py-1.5 text-xs file:mr-2 file:rounded-md file:border-0 file:bg-stone-100 file:px-2 file:py-1 file:text-xs"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <label className="inline-flex items-center gap-2 text-xs text-stone-700">
                      <input
                        type="checkbox"
                        checked={triggerLockdownOnMatch}
                        onChange={(e) => setTriggerLockdownOnMatch(e.target.checked)}
                      />
                      Trigger Emergency Lockdown automatically if a leak match is detected
                    </label>
                    <button
                      type="submit"
                      disabled={busy}
                      className="rounded-lg bg-stone-900 px-4 py-2 text-xs font-medium text-white hover:bg-stone-800 disabled:opacity-50"
                    >
                      {busy ? 'Scanning...' : 'Detect Paper / Trace Source'}
                    </button>
                  </div>
                </form>

                {detectResult && (
                  <div
                    className={`rounded-xl border p-4 text-xs space-y-1.5 ${
                      detectResult.matched
                        ? 'border-red-200 bg-red-50 text-red-900'
                        : 'border-stone-200 bg-stone-50 text-stone-700'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <strong>
                        {detectResult.matched
                          ? `MATCH DETECTED (${detectResult.matchType})`
                          : 'No Matching Sealed Paper or Watermark Found'}
                      </strong>
                      {detectResult.lockdownTriggered && (
                        <StatusBadge tone="danger">LOCKDOWN: {detectResult.lockdownIncidentId}</StatusBadge>
                      )}
                    </div>
                    {detectResult.attribution && (
                      <div className="space-y-1 pt-1">
                        <div>
                          <strong>Attributed Student:</strong> {detectResult.attribution.studentName} (
                          <span className="font-mono">{detectResult.attribution.registrationNumber}</span>)
                        </div>
                        <div>
                          <strong>Centre:</strong> {detectResult.attribution.centreCode} —{' '}
                          {detectResult.attribution.centreName}
                        </div>
                        <div>
                          <strong>Examination:</strong> {detectResult.attribution.examCode} (
                          {detectResult.attribution.examTitle}) · Paper v{detectResult.attribution.versionNumber} ·
                          State: <strong>{detectResult.attribution.lifecycleState}</strong>
                        </div>
                        <div className="text-[11px] opacity-80">
                          Token Issued: {new Date(detectResult.attribution.issuedAt).toLocaleString()} · Access Count:{' '}
                          {detectResult.attribution.useCount}
                        </div>
                      </div>
                    )}
                    {detectResult.examination && (
                      <div className="space-y-1 pt-1">
                        <div>
                          <strong>Matched Examination:</strong> {detectResult.examination.examCode} —{' '}
                          {detectResult.examination.examTitle} (Paper v{detectResult.examination.versionNumber})
                        </div>
                        <div>
                          <strong>Lifecycle State:</strong> {detectResult.examination.lifecycleState} ·{' '}
                          <span className="font-mono">{detectResult.sha256}</span>
                        </div>
                      </div>
                    )}
                    {!detectResult.matched && detectResult.checkedSha256 && (
                      <div className="font-mono text-[11px] text-stone-500">
                        Checked SHA-256: {detectResult.checkedSha256}
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div className="grid gap-6 md:grid-cols-2">
                <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3">
                  <h2 className="text-base font-semibold">Tamper &amp; Integrity Verification</h2>
                  <p className="text-xs text-stone-600">
                    Continuously verifies encrypted blob SHA-256 digests and release signature bindings without
                    exposing plaintext.
                  </p>
                  <button
                    type="button"
                    onClick={handleIntegrityScan}
                    className="rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800"
                  >
                    Run Paper Integrity Scan Now
                  </button>
                  {scanResults.length > 0 && (
                    <div className="mt-3 space-y-2 border-t border-stone-100 pt-3 text-xs">
                      {scanResults.map((sr) => (
                        <div key={sr.examId} className="flex items-center justify-between rounded-lg border border-stone-200 px-3 py-2">
                          <span>
                            <strong className="font-mono">{sr.examCode ?? sr.examId}</strong> v{sr.versionNumber ?? 1}{' '}
                            ({sr.lifecycleState})
                          </span>
                          <StatusBadge tone={sr.valid ? 'success' : 'danger'}>
                            {sr.valid ? 'INTACT' : 'TAMPERED / LOCKED'}
                          </StatusBadge>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <form
                  onSubmit={handleManualLockdown}
                  className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3"
                >
                  <h2 className="text-base font-semibold text-red-800">Manual Emergency Lockdown</h2>
                  <select
                    value={lockdownForm.examId}
                    onChange={(e) => setLockdownForm({ ...lockdownForm, examId: e.target.value })}
                    className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                  >
                    {dashboard.exams.map((ex) => (
                      <option key={ex.id} value={ex.id}>
                        {ex.exam_code} ({ex.paper_lifecycle_state ?? 'DRAFT'})
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    required
                    minLength={5}
                    placeholder="Emergency lockdown justification..."
                    value={lockdownForm.reason}
                    onChange={(e) => setLockdownForm({ ...lockdownForm, reason: e.target.value })}
                    className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                  />
                  <button
                    type="submit"
                    className="rounded-lg border border-red-300 bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700"
                  >
                    Activate Emergency Lockdown
                  </button>
                </form>
              </div>

              <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-4">
                <h2 className="text-base font-semibold">Security Incident Investigation Console</h2>
                {incidents.length === 0 ? (
                  <p className="text-sm text-stone-500">No security incidents recorded.</p>
                ) : (
                  incidents.map((inc) => (
                    <div key={inc.incident_id} className="rounded-xl border border-stone-200 p-4 text-xs space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold">{inc.incident_id}</span>
                          <StatusBadge
                            tone={
                              inc.severity === 'CRITICAL'
                                ? 'danger'
                                : inc.severity === 'HIGH'
                                  ? 'warning'
                                  : 'neutral'
                            }
                          >
                            {inc.severity} (Risk {inc.risk_score})
                          </StatusBadge>
                          <StatusBadge tone="neutral">{inc.containment_status}</StatusBadge>
                          {inc.paper_lifecycle_state && (
                            <StatusBadge tone="neutral">Paper: {inc.paper_lifecycle_state}</StatusBadge>
                          )}
                        </div>
                        <span className="text-stone-500">{new Date(inc.created_at).toLocaleString()}</span>
                      </div>
                      <p className="text-sm text-stone-800">{inc.reason}</p>
                      <div className="text-stone-500">
                        Rule: <span className="font-mono">{inc.detection_rule}</span> · Exam:{' '}
                        {inc.exam_code ?? 'Global'} v{inc.paper_version_number ?? '-'} · Actor:{' '}
                        {inc.actor_role ?? 'anonymous'}
                      </div>
                      <div className="text-stone-500">
                        Actions: <span className="font-mono">{inc.actions_taken_json}</span>
                      </div>
                      {inc.investigation_status !== 'resolved' &&
                        inc.investigation_status !== 'compromised_replaced' && (
                          <div className="flex flex-wrap items-center gap-2 border-t border-stone-100 pt-3">
                            <input
                              type="text"
                              placeholder="Document forensic findings / recovery rationale..."
                              value={investigationNotes[inc.incident_id] ?? ''}
                              onChange={(e) =>
                                setInvestigationNotes({ ...investigationNotes, [inc.incident_id]: e.target.value })
                              }
                              className="flex-1 rounded-lg border border-stone-300 px-3 py-1.5 text-xs"
                            />
                            {inc.investigation_status === 'open' && (
                              <button
                                type="button"
                                onClick={() => handleStartInvestigation(inc.incident_id)}
                                className="rounded-lg border border-stone-300 px-3 py-1.5 text-xs font-medium hover:bg-stone-100"
                              >
                                Start Investigation
                              </button>
                            )}
                            {inc.investigation_status !== 'recovery_pending' && (
                              <button
                                type="button"
                                onClick={() => handleRequestRecovery(inc.incident_id)}
                                className="rounded-lg bg-stone-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-stone-800"
                              >
                                Submit for 3/5 Trustee Recovery
                              </button>
                            )}
                            {inc.investigation_status === 'recovery_pending' && (
                              <span className="text-stone-600">
                                Awaiting Trustee Recovery Quorum ({inc.reauth_votes}/3 reauth · {inc.replace_votes}/3
                                replace)
                              </span>
                            )}
                          </div>
                        )}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {tab === 'operations' && (
            <div className="grid gap-6 md:grid-cols-2">
              <form onSubmit={handleCreateCentre} className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3">
                <h2 className="text-base font-semibold">Register Examination Centre</h2>
                <input
                  type="text"
                  required
                  placeholder="Centre Code (e.g. 104)"
                  value={centreForm.code}
                  onChange={(e) => setCentreForm({ ...centreForm, code: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                />
                <input
                  type="text"
                  required
                  placeholder="Centre Name"
                  value={centreForm.name}
                  onChange={(e) => setCentreForm({ ...centreForm, name: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                />
                <input
                  type="text"
                  required
                  placeholder="Location"
                  value={centreForm.location}
                  onChange={(e) => setCentreForm({ ...centreForm, location: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800"
                >
                  Create Centre
                </button>
              </form>

              <form
                onSubmit={handleCreateReleaseRequest}
                className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3"
              >
                <h2 className="text-base font-semibold">Initiate Trustee Release Request</h2>
                <p className="text-xs text-stone-500">
                  Creates a pending release request requiring 3-of-5 independent trustee approvals.
                </p>
                <select
                  value={releaseForm.examId}
                  onChange={(e) => setReleaseForm({ ...releaseForm, examId: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                >
                  {dashboard.exams.map((ex) => (
                    <option key={ex.id} value={ex.id}>
                      {ex.exam_code} — {ex.title}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  required
                  placeholder="Session Identifier (e.g. AFTERNOON-2026)"
                  value={releaseForm.sessionIdentifier}
                  onChange={(e) => setReleaseForm({ ...releaseForm, sessionIdentifier: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800"
                >
                  Create Release Request
                </button>
              </form>
            </div>
          )}

          {tab === 'centres_offline' && (
            <div className="space-y-6">
              {centreSummary && (
                <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                  <div className="rounded-2xl border border-stone-200 bg-white p-5">
                    <div className="text-xs text-stone-500">Registered Centres</div>
                    <div className="mt-1 text-2xl font-semibold">
                      {centreSummary.totalCentres} / {centreSummary.maxCentres}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-5">
                    <div className="text-xs text-stone-500">Online Centres (80%)</div>
                    <div className="mt-1 text-2xl font-semibold">{centreSummary.onlineCentres} / 400</div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-5">
                    <div className="text-xs text-stone-500">Offline-Capable (20%)</div>
                    <div className="mt-1 text-2xl font-semibold">
                      {centreSummary.offlineCapableCentres} / {centreSummary.targetOfflineCapableCentres}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-5">
                    <div className="text-xs text-stone-500">500-Centre Split Check</div>
                    <div className="mt-2">
                      <StatusBadge tone={centreSummary.is500CentreSplitCompliant ? 'success' : 'neutral'}>
                        {centreSummary.is500CentreSplitCompliant ? '400/100 Compliant' : 'Partial / Custom'}
                      </StatusBadge>
                    </div>
                  </div>
                </div>
              )}

              {issuedCredSecret && (
                <div className="rounded-2xl border border-amber-300 bg-amber-50 p-5 text-xs text-amber-950 space-y-1.5">
                  <div className="font-semibold">
                    One-Time Centre Credential Issued for {issuedCredSecret.centreCode} (Store securely; never logged)
                  </div>
                  <div>
                    Credential ID: <span className="font-mono">{issuedCredSecret.credentialId}</span>
                  </div>
                  <div className="break-all">
                    Secret: <span className="font-mono">{issuedCredSecret.rawSecret}</span>
                  </div>
                  {issuedCredSecret.offlineCertB64 && (
                    <div className="break-all">
                      Signed Offline Cert: <span className="font-mono">{issuedCredSecret.offlineCertB64}</span>
                    </div>
                  )}
                </div>
              )}

              <div className="rounded-2xl border border-stone-200 bg-white p-6">
                <h2 className="mb-3 text-base font-semibold">Centre Registry &amp; Unique Credentials (Showing up to 100)</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-stone-200 text-stone-500">
                        <th className="pb-2">Code</th>
                        <th className="pb-2">Name / Location</th>
                        <th className="pb-2">Mode</th>
                        <th className="pb-2">Status</th>
                        <th className="pb-2">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-stone-100">
                      {managedCentres.map((c) => (
                        <tr key={c.id}>
                          <td className="py-2 font-mono font-medium">{c.code}</td>
                          <td className="py-2">
                            {c.name} · <span className="text-stone-500">{c.location}</span>
                          </td>
                          <td className="py-2">
                            <StatusBadge tone={c.connectivity_mode === 'OFFLINE_CAPABLE' ? 'warning' : 'neutral'}>
                              {c.connectivity_mode}
                            </StatusBadge>
                          </td>
                          <td className="py-2">
                            <StatusBadge tone={c.status === 'active' ? 'success' : 'danger'}>{c.status}</StatusBadge>
                          </td>
                          <td className="py-2 flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              onClick={async () => {
                                setError(null);
                                try {
                                  await apiRequest(`/api/admin/centres/${c.id}/connectivity`, {
                                    method: 'PATCH',
                                    body: {
                                      connectivityMode:
                                        c.connectivity_mode === 'ONLINE' ? 'OFFLINE_CAPABLE' : 'ONLINE',
                                    },
                                  });
                                  await loadScalePanels();
                                } catch (err) {
                                  setError(err instanceof ApiError ? err.message : 'Mode update failed.');
                                }
                              }}
                              className="rounded border border-stone-300 px-2 py-1 hover:bg-stone-50"
                            >
                              Toggle Mode
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                setError(null);
                                try {
                                  await apiRequest(`/api/admin/centres/${c.id}/status`, {
                                    method: 'PATCH',
                                    body: { status: c.status === 'active' ? 'suspended' : 'active' },
                                  });
                                  await loadScalePanels();
                                } catch (err) {
                                  setError(err instanceof ApiError ? err.message : 'Status update failed.');
                                }
                              }}
                              className="rounded border border-stone-300 px-2 py-1 hover:bg-stone-50"
                            >
                              {c.status === 'active' ? 'Suspend' : 'Activate'}
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                setError(null);
                                try {
                                  const cred = await apiRequest<{
                                    centreCode: string;
                                    credentialId: string;
                                    rawSecret: string;
                                    offlineCertB64: string | null;
                                  }>(`/api/admin/centres/${c.id}/credentials`, { method: 'POST', body: {} });
                                  setIssuedCredSecret(cred);
                                  await loadScalePanels();
                                } catch (err) {
                                  setError(err instanceof ApiError ? err.message : 'Credential issue failed.');
                                }
                              }}
                              className="rounded bg-stone-900 px-2 py-1 text-white hover:bg-stone-800"
                            >
                              Issue Credential
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {centreCreds.length > 0 && (
                  <div className="mt-4 border-t border-stone-100 pt-3">
                    <div className="mb-2 text-xs font-semibold text-stone-700">Active &amp; Revoked Centre Credentials</div>
                    <div className="grid gap-2 sm:grid-cols-2 text-xs">
                      {centreCreds.slice(0, 10).map((cr) => (
                        <div key={cr.id} className="flex items-center justify-between rounded border border-stone-100 p-2">
                          <div>
                            <span className="font-mono font-medium">{cr.centre_code}</span> · {cr.secret_prefix}… ({cr.connectivity_mode})
                          </div>
                          {cr.revoked_at ? (
                            <StatusBadge tone="danger">revoked</StatusBadge>
                          ) : (
                            <button
                              type="button"
                              onClick={async () => {
                                await apiRequest(`/api/admin/centre-credentials/${cr.id}/revoke`, {
                                  method: 'POST',
                                  body: { reason: 'Admin revocation' },
                                });
                                await loadScalePanels();
                              }}
                              className="text-red-700 underline"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-4">
                <div>
                  <h2 className="text-base font-semibold">Offline Release Authorization (Max 200 Bytes Ed25519)</h2>
                  <p className="mt-1 text-xs text-stone-600">
                    Issues a compact 137-byte raw / 183-byte serialized Ed25519 payload strictly for OFFLINE_CAPABLE
                    centres after 3-of-5 trustee authorization.
                  </p>
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  <select
                    value={offlineIssueForm.examId}
                    onChange={(e) => setOfflineIssueForm({ ...offlineIssueForm, examId: e.target.value })}
                    className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
                  >
                    {dashboard.exams.map((ex) => (
                      <option key={ex.id} value={ex.id}>
                        {ex.exam_code} — {ex.title}
                      </option>
                    ))}
                  </select>
                  <select
                    value={offlineIssueForm.centreId}
                    onChange={(e) => setOfflineIssueForm({ ...offlineIssueForm, centreId: e.target.value })}
                    className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
                  >
                    <option value="">Select OFFLINE_CAPABLE centre</option>
                    {managedCentres
                      .filter((c) => c.connectivity_mode === 'OFFLINE_CAPABLE')
                      .map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.code} — {c.name}
                        </option>
                      ))}
                  </select>
                  <button
                    type="button"
                    disabled={!offlineIssueForm.examId || !offlineIssueForm.centreId}
                    onClick={async () => {
                      setError(null);
                      try {
                        const res = await apiRequest<NonNullable<typeof issuedOfflinePayload>>(
                          '/api/admin/offline-releases/issue',
                          { method: 'POST', body: offlineIssueForm }
                        );
                        setIssuedOfflinePayload(res);
                        setInfo(
                          `Offline release payload issued (${res.rawBytesLength}B binary / ${res.serializedBytesLength}B base64url <= 200B).`
                        );
                        await loadScalePanels();
                      } catch (err) {
                        setError(err instanceof ApiError ? err.message : 'Offline release issue failed.');
                      }
                    }}
                    className="rounded-lg bg-stone-900 px-4 py-2 text-xs font-medium text-white hover:bg-stone-800 disabled:opacity-50"
                  >
                    Issue &lt;=200B Release Payload
                  </button>
                </div>

                {issuedOfflinePayload && (
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-950 space-y-1">
                    <div>
                      <strong>Payload Size:</strong> {issuedOfflinePayload.rawBytesLength} raw binary bytes ·{' '}
                      {issuedOfflinePayload.serializedBytesLength} base64url bytes (limit: 200)
                    </div>
                    <div className="break-all font-mono">{issuedOfflinePayload.payloadB64u}</div>
                  </div>
                )}

                <div className="grid gap-4 md:grid-cols-2">
                  <div>
                    <h3 className="mb-2 text-xs font-semibold text-stone-700">Issued Offline Authorizations</h3>
                    <div className="space-y-2 text-xs">
                      {offlineAuths.map((a) => (
                        <div key={a.id} className="rounded-lg border border-stone-100 p-2.5 flex justify-between">
                          <div>
                            <div className="font-medium">
                              {a.centre_code} · {a.exam_code} (v{a.paper_version_number})
                            </div>
                            <div className="text-stone-500">{a.payload_bytes} bytes · Exp {new Date(a.expires_at).toLocaleTimeString()}</div>
                          </div>
                          <div className="flex items-center gap-2">
                            <StatusBadge tone={a.revoked_at ? 'danger' : a.used_at ? 'neutral' : 'success'}>
                              {a.revoked_at ? 'revoked' : a.used_at ? 'used' : 'active'}
                            </StatusBadge>
                            {!a.revoked_at && (
                              <button
                                type="button"
                                onClick={async () => {
                                  await apiRequest(`/api/admin/offline-releases/${a.id}/revoke`, {
                                    method: 'POST',
                                    body: { reason: 'Admin revocation' },
                                  });
                                  await loadScalePanels();
                                }}
                                className="text-red-700 underline"
                              >
                                Revoke
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div>
                    <h3 className="mb-2 text-xs font-semibold text-stone-700">Offline Audit Synchronization</h3>
                    <div className="space-y-2 text-xs">
                      {offlineSyncEvents.map((ev) => (
                        <div key={ev.event_id} className="rounded-lg border border-stone-100 p-2.5 flex justify-between">
                          <div>
                            <div className="font-mono">{ev.centre_code} · {ev.event_type}</div>
                            {ev.conflict_reason && <div className="text-red-700">{ev.conflict_reason}</div>}
                          </div>
                          <StatusBadge
                            tone={ev.sync_status === 'accepted' ? 'success' : 'danger'}
                          >
                            {ev.sync_status}
                          </StatusBadge>
                        </div>
                      ))}
                      {offlineSyncEvents.length === 0 && (
                        <div className="text-stone-500">No offline audit events synchronized yet.</div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'qbank' && (
            <div className="space-y-6">
              {qbOverview && (
                <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
                  <div className="rounded-2xl border border-stone-200 bg-white p-4">
                    <div className="text-xs text-stone-500">Total Submissions</div>
                    <div className="mt-1 text-xl font-semibold">
                      {qbOverview.totalSubmissions} / {qbOverview.maxTotalCapacity}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-4">
                    <div className="text-xs text-stone-500">Approved Bank</div>
                    <div className="mt-1 text-xl font-semibold">
                      {qbOverview.approvedCount} / {qbOverview.minApprovedBankTarget}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-4">
                    <div className="text-xs text-stone-500">Pending Review</div>
                    <div className="mt-1 text-xl font-semibold">{qbOverview.submittedCount}</div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-4">
                    <div className="text-xs text-stone-500">Rejected / Archived</div>
                    <div className="mt-1 text-xl font-semibold">
                      {qbOverview.rejectedCount} / {qbOverview.archivedCount}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-stone-200 bg-white p-4">
                    <div className="text-xs text-stone-500">Active Setters</div>
                    <div className="mt-1 text-xl font-semibold">
                      {qbOverview.settersCount} / {qbOverview.maxSetters}
                    </div>
                  </div>
                </div>
              )}

              <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold">10 Topics &amp; 90-Question Paper Generator</h2>
                    <p className="text-xs text-stone-600">
                      Enforces 10 topics × 9 questions (90 total), 1 mark/question (90 marks), and max 6/setter (at
                      least 15 distinct setters).
                    </p>
                  </div>
                  {(!qbOverview || qbOverview.topicsCount < 10) && (
                    <button
                      type="button"
                      onClick={async () => {
                        await apiRequest('/api/admin/topics/init', { method: 'POST', body: {} });
                        setInfo('Initialized 10 examination topics.');
                        await loadScalePanels();
                      }}
                      className="rounded-lg border border-stone-300 px-3 py-1.5 text-xs font-medium hover:bg-stone-50"
                    >
                      Initialize 10 Topics
                    </button>
                  )}
                </div>

                {qbOverview && (
                  <div className="grid gap-2 sm:grid-cols-2 md:grid-cols-5 text-xs">
                    {qbOverview.topicsBreakdown.map((t) => (
                      <div key={t.topicId} className="rounded-lg border border-stone-100 p-2.5">
                        <div className="font-medium">{t.code}</div>
                        <div className="truncate text-stone-600">{t.name}</div>
                        <div className="mt-1 font-mono text-stone-800">
                          {t.approved} approved / {t.total} total
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <select
                    value={genExamId}
                    onChange={(e) => setGenExamId(e.target.value)}
                    className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
                  >
                    {dashboard.exams.map((ex) => (
                      <option key={ex.id} value={ex.id}>
                        {ex.exam_code} — {ex.title}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    disabled={!genExamId}
                    onClick={async () => {
                      setError(null);
                      try {
                        const res = await apiRequest<{ validationReport: NonNullable<typeof genReport> }>(
                          '/api/admin/papers/generate',
                          { method: 'POST', body: { examId: genExamId } }
                        );
                        setGenReport(res.validationReport);
                        setInfo('90-question paper generated, validated, and AES-256-GCM encrypted.');
                        await loadDashboard();
                      } catch (err) {
                        setError(err instanceof ApiError ? err.message : 'Paper generation failed.');
                      }
                    }}
                    className="rounded-lg bg-stone-900 px-4 py-2 text-xs font-medium text-white hover:bg-stone-800 disabled:opacity-50"
                  >
                    Generate Validated 90-Question Paper
                  </button>
                </div>

                {genReport && (
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-950 space-y-1">
                    <div className="font-semibold">
                      Validation Report: {genReport.valid ? 'PASSED' : 'FAILED'} (Encrypted v{genReport.versionNumber})
                    </div>
                    <div>
                      Questions: {genReport.totalQuestions} · Total Marks: {genReport.totalMarks} · Distinct Topics:{' '}
                      {genReport.distinctTopics} · Distinct Setters: {genReport.distinctSetters} · Max/Setter:{' '}
                      {genReport.maxQuestionsByAnySetter}
                    </div>
                  </div>
                )}
              </div>

              <div className="grid gap-6 md:grid-cols-2">
                <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3">
                  <h2 className="text-base font-semibold">Register Independent Setter (Max 45)</h2>
                  <div className="grid gap-2 sm:grid-cols-2 text-xs">
                    <input
                      placeholder="Setter Code (e.g. SETTER-01)"
                      value={setterForm.setterCode}
                      onChange={(e) => setSetterForm({ ...setterForm, setterCode: e.target.value })}
                      className="rounded-lg border border-stone-300 px-3 py-2"
                    />
                    <input
                      placeholder="Username"
                      value={setterForm.username}
                      onChange={(e) => setSetterForm({ ...setterForm, username: e.target.value })}
                      className="rounded-lg border border-stone-300 px-3 py-2"
                    />
                    <input
                      placeholder="Full Name"
                      value={setterForm.fullName}
                      onChange={(e) => setSetterForm({ ...setterForm, fullName: e.target.value })}
                      className="rounded-lg border border-stone-300 px-3 py-2"
                    />
                    <input
                      placeholder="Phone (+91...)"
                      value={setterForm.phone}
                      onChange={(e) => setSetterForm({ ...setterForm, phone: e.target.value })}
                      className="rounded-lg border border-stone-300 px-3 py-2"
                    />
                    <input
                      placeholder="Specialty"
                      value={setterForm.subjectSpecialty}
                      onChange={(e) => setSetterForm({ ...setterForm, subjectSpecialty: e.target.value })}
                      className="rounded-lg border border-stone-300 px-3 py-2"
                    />
                    <input
                      type="password"
                      placeholder="Password (min 10 chars)"
                      value={setterForm.password}
                      onChange={(e) => setSetterForm({ ...setterForm, password: e.target.value })}
                      className="rounded-lg border border-stone-300 px-3 py-2"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      setError(null);
                      try {
                        await apiRequest('/api/admin/setters', { method: 'POST', body: setterForm });
                        setSetterForm({
                          username: '',
                          fullName: '',
                          phone: '',
                          password: '',
                          setterCode: '',
                          subjectSpecialty: '',
                        });
                        setInfo('Question setter registered.');
                        await loadScalePanels();
                      } catch (err) {
                        setError(err instanceof ApiError ? err.message : 'Failed to register setter.');
                      }
                    }}
                    className="rounded-lg bg-stone-900 px-4 py-2 text-xs font-medium text-white hover:bg-stone-800"
                  >
                    Register Setter
                  </button>
                  <div className="max-h-48 overflow-y-auto space-y-1.5 pt-2 text-xs">
                    {settersList.map((s) => (
                      <div key={s.setter_id} className="flex items-center justify-between rounded border border-stone-100 p-2">
                        <div>
                          <span className="font-mono font-medium">{s.setter_code}</span> · {s.full_name} (
                          {s.total_submissions}/75)
                        </div>
                        <StatusBadge tone={s.status === 'active' ? 'success' : 'danger'}>{s.status}</StatusBadge>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3">
                  <h2 className="text-base font-semibold">Question Submission Review Queue</h2>
                  <div className="max-h-80 overflow-y-auto space-y-2 text-xs">
                    {bankQuestions.map((q) => (
                      <div key={q.id} className="rounded-lg border border-stone-100 p-2.5 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-medium">
                            {q.question_code} · {q.topic_code}
                          </span>
                          <StatusBadge
                            tone={
                              q.approval_status === 'approved'
                                ? 'success'
                                : q.approval_status === 'rejected'
                                  ? 'danger'
                                  : 'neutral'
                            }
                          >
                            {q.approval_status}
                          </StatusBadge>
                        </div>
                        <div className="text-stone-700">{q.question_text}</div>
                        <div className="flex gap-2 pt-1">
                          {(['approved', 'rejected', 'archived'] as const).map((dec) => (
                            <button
                              key={dec}
                              type="button"
                              onClick={async () => {
                                await apiRequest(`/api/admin/questions/${q.id}/review`, {
                                  method: 'POST',
                                  body: { decision: dec },
                                });
                                await loadScalePanels();
                              }}
                              className="rounded border border-stone-300 px-2 py-0.5 hover:bg-stone-50"
                            >
                              {dec}
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'users' && (
            <div className="space-y-6">
              <div className="rounded-2xl border border-stone-200 bg-white p-6">
                <h2 className="mb-3 text-base font-semibold">Five Independent Trustees</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className="border-b border-stone-200 text-xs text-stone-500">
                        <th className="pb-2">Slot</th>
                        <th className="pb-2">Name</th>
                        <th className="pb-2">Username</th>
                        <th className="pb-2">Status</th>
                        <th className="pb-2 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-stone-100">
                      {dashboard.trustees.map((t) => (
                        <tr key={t.id}>
                          <td className="py-2.5 font-mono text-xs">#{t.slot_number}</td>
                          <td className="py-2.5 font-medium">{t.full_name}</td>
                          <td className="py-2.5 font-mono text-xs">{t.username}</td>
                          <td className="py-2.5">
                            <StatusBadge tone={t.trustee_status === 'active' ? 'success' : 'danger'}>
                              {t.trustee_status}
                            </StatusBadge>
                          </td>
                          <td className="py-2.5 text-right">
                            <button
                              type="button"
                              onClick={() =>
                                handleToggleTrustee(
                                  t.id,
                                  t.trustee_status === 'active' ? 'suspended' : 'active'
                                )
                              }
                              className="rounded-md border border-stone-200 px-2.5 py-1 text-xs hover:bg-stone-100"
                            >
                              {t.trustee_status === 'active' ? 'Suspend' : 'Activate'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="grid gap-6 md:grid-cols-2">
                <div className="rounded-2xl border border-stone-200 bg-white p-6">
                  <h3 className="mb-3 text-sm font-semibold">Registered Students ({dashboard.students.length})</h3>
                  <ul className="divide-y divide-stone-100 text-xs">
                    {dashboard.students.map((s) => (
                      <li key={s.id} className="flex justify-between py-2">
                        <span>
                          <strong className="font-mono">{s.registration_number}</strong> · {s.full_name}
                        </span>
                        <span className="text-stone-500">Centre {s.centre_code}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="rounded-2xl border border-stone-200 bg-white p-6">
                  <h3 className="mb-3 text-sm font-semibold">Centre Conductors ({dashboard.conductors.length})</h3>
                  <ul className="divide-y divide-stone-100 text-xs">
                    {dashboard.conductors.map((c) => (
                      <li key={c.id} className="flex justify-between py-2">
                        <span>
                          <strong>{c.full_name}</strong> ({c.username})
                        </span>
                        <span className="text-stone-500">Centre {c.centre_code}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}

          {tab === 'audit' && (
            <div className="space-y-6">
              <form onSubmit={handlePolicyUpdate} className="rounded-2xl border border-stone-200 bg-white p-6">
                <h2 className="mb-4 text-base font-semibold">OTP Security Policy</h2>
                <div className="grid gap-4 md:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-stone-700">OTP TTL (seconds)</label>
                    <input
                      type="number"
                      min={60}
                      max={900}
                      value={policyForm.ttlSeconds}
                      onChange={(e) => setPolicyForm({ ...policyForm, ttlSeconds: Number(e.target.value) })}
                      className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-stone-700">Max Verify Attempts</label>
                    <input
                      type="number"
                      min={3}
                      max={10}
                      value={policyForm.maxAttempts}
                      onChange={(e) => setPolicyForm({ ...policyForm, maxAttempts: Number(e.target.value) })}
                      className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-stone-700">Resend Cooldown (sec)</label>
                    <input
                      type="number"
                      min={10}
                      max={300}
                      value={policyForm.resendCooldownSeconds}
                      onChange={(e) =>
                        setPolicyForm({ ...policyForm, resendCooldownSeconds: Number(e.target.value) })
                      }
                      className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  className="mt-4 rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800"
                >
                  Save OTP Policy
                </button>
              </form>

              <div className="rounded-2xl border border-stone-200 bg-white p-6">
                <h2 className="mb-3 text-base font-semibold">Tamper-Evident Audit Log</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-stone-200 text-stone-500">
                        <th className="pb-2">Time</th>
                        <th className="pb-2">Role</th>
                        <th className="pb-2">Action</th>
                        <th className="pb-2">Result</th>
                        <th className="pb-2">Entry Hash</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-stone-100">
                      {auditLogs.map((log) => (
                        <tr key={log.id}>
                          <td className="py-2 text-stone-500">{new Date(log.timestamp).toLocaleString()}</td>
                          <td className="py-2">{log.actor_role ?? 'system'}</td>
                          <td className="py-2 font-mono">{log.action}</td>
                          <td className="py-2">
                            <StatusBadge tone={log.result === 'success' ? 'success' : 'danger'}>
                              {log.result}
                            </StatusBadge>
                          </td>
                          <td className="py-2 font-mono text-stone-500">{log.entry_hash.slice(0, 16)}...</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </PortalShell>
  );
}
