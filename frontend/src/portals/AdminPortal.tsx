import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  BarChart3,
  BookOpen,
  Building2,
  EyeOff,
  FileSpreadsheet,
  GraduationCap,
  KeyRound,
  LayoutDashboard,
  LockKeyhole,
  Search,
  Settings,
  ShieldAlert,
  User,
  Users,
} from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { ConfirmDialog, PortalShell, StatusBadge, type NavItem } from '../components/PortalShell.tsx';
import { AccountSettingsPanel, ProfilePanel } from '../components/AccountPanels.tsx';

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
    scheduled_start: string;
    scheduled_end: string;
    duration_minutes: number;
    status: string;
    current_paper_version: number | null;
    paper_lifecycle_state?: string | null;
    lockdown_incident_id?: string | null;
  }>;
  conductors: Array<{
    id: string;
    username: string;
    full_name: string;
    centre_code: string | null;
    password_setup_required?: number;
  }>;
  students: Array<{ id: string; full_name: string; registration_number: string; centre_code: string }>;
  trustees: Array<{
    id: string;
    user_id?: string;
    slot_number: number;
    trustee_status: string;
    username: string;
    full_name: string;
    mfa_enabled: number;
    password_setup_required?: number;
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

interface ReportsSummary {
  generatedAt: string;
  examSummaries: Array<{
    id: string;
    exam_code: string;
    title: string;
    status: string;
    assigned_students: number;
    present_students: number;
    submitted_count: number;
    auto_submitted_count: number;
    paper_lifecycle_state: string | null;
  }>;
  incidentSummary: Array<{ severity: string; count: number }>;
  offlineSummary: {
    total_authorizations: number;
    consumed_count: number | null;
    revoked_count: number | null;
  };
}

export function AdminPortal({ onBack }: { onBack: () => void }) {
  const [stage, setStage] = useState<'login' | 'initial_setup' | 'mfa' | 'dashboard'>('login');
  const [nav, setNav] = useState<
    | 'dashboard'
    | 'exams'
    | 'qbank'
    | 'centres'
    | 'trustees'
    | 'setters'
    | 'reports'
    | 'security'
    | 'audit'
    | 'settings'
    | 'profile'
  >('dashboard');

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
  const [reports, setReports] = useState<ReportsSummary | null>(null);

  const [incidents, setIncidents] = useState<
    Array<{
      incident_id: string;
      severity: string;
      exam_code: string | null;
      paper_version_number: number | null;
      paper_lifecycle_state: string | null;
      actor_role: string | null;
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
  const [confirmLockdownOpen, setConfirmLockdownOpen] = useState(false);
  const [investigationNotes, setInvestigationNotes] = useState<Record<string, string>>({});
  const [scanResults, setScanResults] = useState<
    Array<{
      examId: string;
      examCode?: string;
      versionNumber?: number;
      lifecycleState?: string;
      valid: boolean;
    }>
  >([]);
  const [detectQuery, setDetectQuery] = useState('');
  const [triggerLockdownOnMatch, setTriggerLockdownOnMatch] = useState(false);
  const [detectResult, setDetectResult] = useState<{
    matched: boolean;
    matchType: string;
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

  // Exam & Centre & Release forms
  const [centreForm, setCentreForm] = useState({ code: '', name: '', location: '', connectivityMode: 'ONLINE' as 'ONLINE' | 'OFFLINE_CAPABLE' });
  const [examForm, setExamForm] = useState({
    examCode: '',
    title: '',
    subjectName: '',
    durationMinutes: 90,
    startOffsetMinutes: 0,
  });
  const [releaseForm, setReleaseForm] = useState({ examId: '', sessionIdentifier: '' });
  const [policyForm, setPolicyForm] = useState({ ttlSeconds: 300, maxAttempts: 5, resendCooldownSeconds: 30 });
  const [issuedSetupBanner, setIssuedSetupBanner] = useState<{ username: string; role: string; setupCode: string; expiresAt: string } | null>(null);

  // 500 Centres & Offline pagination/search
  const [centreSearch, setCentreSearch] = useState('');
  const [centreModeFilter, setCentreModeFilter] = useState<'' | 'ONLINE' | 'OFFLINE_CAPABLE'>('');
  const [centrePage, setCentrePage] = useState(0);
  const [centreSummary, setCentreSummary] = useState<{
    totalCentres: number;
    maxCentres: number;
    onlineCentres: number;
    offlineCapableCentres: number;
    targetOfflineCapableCentres: number;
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
    }>
  >([]);
  const [centreCreds, setCentreCreds] = useState<
    Array<{
      id: string;
      centre_code: string;
      secret_prefix: string;
      connectivity_mode: string;
      revoked_at: string | null;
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
    }>
  >([]);
  const [issuedOfflinePayload, setIssuedOfflinePayload] = useState<{
    payloadB64u: string;
    rawBytesLength: number;
    serializedBytesLength: number;
  } | null>(null);
  const [offlineIssueForm, setOfflineIssueForm] = useState({ examId: '', centreId: '' });

  // Question Bank & Setters
  const [qbOverview, setQbOverview] = useState<{
    topicsCount: number;
    settersCount: number;
    maxSetters: number;
    maxTotalCapacity: number;
    totalSubmissions: number;
    submittedCount: number;
    approvedCount: number;
    rejectedCount: number;
    archivedCount: number;
    minApprovedBankTarget: number;
    topicsBreakdown: Array<{ topicId: string; topicNumber: number; code: string; name: string; total: number; approved: number }>;
  } | null>(null);
  const [settersList, setSettersList] = useState<
    Array<{
      setter_id: string;
      user_id: string;
      setter_code: string;
      username: string;
      full_name: string;
      subject_specialty: string;
      status: string;
      total_submissions: number;
      approved_count: number;
      password_setup_required?: number;
    }>
  >([]);
  const [qSearch, setQSearch] = useState('');
  const [qStatusFilter, setQStatusFilter] = useState<'' | 'submitted' | 'approved' | 'rejected' | 'archived'>('');
  const [qPage, setQPage] = useState(0);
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
  } | null>(null);

  async function loadCentresPanel(page = centrePage, search = centreSearch, mode = centreModeFilter) {
    const params = new URLSearchParams({ limit: '50', offset: String(page * 50) });
    if (search.trim()) params.set('search', search.trim());
    if (mode) params.set('connectivityMode', mode);
    const ctrRes = await apiRequest<{
      summary: NonNullable<typeof centreSummary>;
      centres: typeof managedCentres;
    }>(`/api/admin/centres?${params.toString()}`);
    setCentreSummary(ctrRes.summary);
    setManagedCentres(ctrRes.centres);
    const firstOffline = ctrRes.centres.find((c) => c.connectivity_mode === 'OFFLINE_CAPABLE');
    if (firstOffline) {
      setOfflineIssueForm((prev) => ({ ...prev, centreId: prev.centreId || firstOffline.id }));
    }
  }

  async function loadQuestionsPanel(page = qPage, search = qSearch, status = qStatusFilter) {
    const params = new URLSearchParams({ limit: '25', offset: String(page * 25) });
    if (search.trim()) params.set('search', search.trim());
    if (status) params.set('status', status);
    const qRes = await apiRequest<{ questions: typeof bankQuestions }>(`/api/admin/questions?${params.toString()}`);
    setBankQuestions(qRes.questions);
  }

  async function loadScalePanels() {
    const [credRes, offRes, qbRes, setRes, repRes] = await Promise.all([
      apiRequest<{ credentials: typeof centreCreds }>('/api/admin/centre-credentials'),
      apiRequest<{ authorizations: typeof offlineAuths; syncedEvents: typeof offlineSyncEvents }>(
        '/api/admin/offline-releases'
      ),
      apiRequest<NonNullable<typeof qbOverview>>('/api/admin/question-bank/overview'),
      apiRequest<{ setters: typeof settersList }>('/api/admin/setters'),
      apiRequest<ReportsSummary>('/api/admin/reports'),
      loadCentresPanel(),
      loadQuestionsPanel(),
    ]);
    setCentreCreds(credRes.credentials);
    setOfflineAuths(offRes.authorizations);
    setOfflineSyncEvents(offRes.syncedEvents);
    setQbOverview(qbRes);
    setSettersList(setRes.setters);
    setReports(repRes);
  }

  async function loadDashboard() {
    const data = await apiRequest<AdminDashboard>('/api/admin/dashboard');
    setDashboard(data);
    setPolicyForm({
      ttlSeconds: data.otpPolicy.ttlSeconds,
      maxAttempts: data.otpPolicy.maxAttempts,
      resendCooldownSeconds: data.otpPolicy.resendCooldownSeconds,
    });
    setReleaseForm((prev) => ({ ...prev, examId: prev.examId || data.exams[0]?.id || '' }));
    setLockdownForm((prev) => ({ ...prev, examId: prev.examId || data.exams[0]?.id || '' }));
    setGenExamId((prev) => prev || data.exams[0]?.id || '');
    setOfflineIssueForm((prev) => ({ ...prev, examId: prev.examId || data.exams[0]?.id || '' }));

    const [auditRes, incRes] = await Promise.all([
      apiRequest<{
        logs: Array<{ id: number; timestamp: string; actor_role: string | null; action: string; result: string; entry_hash: string }>;
      }>('/api/admin/audit-logs?limit=50'),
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
      setSetupForm({ adminId: '', email: '', phone: '', bootstrapSecret: '', newPassword: '', confirmPassword: '' });
      setStage('login');
      setInfo('Initial administrator created and initial setup permanently disabled.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Initial administrator setup failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateExam(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      const start = new Date(Date.now() + examForm.startOffsetMinutes * 60_000);
      const end = new Date(start.getTime() + examForm.durationMinutes * 60_000);
      await apiRequest('/api/admin/exams', {
        method: 'POST',
        body: {
          examCode: examForm.examCode,
          title: examForm.title,
          subjectName: examForm.subjectName,
          scheduledStart: start.toISOString(),
          scheduledEnd: end.toISOString(),
          durationMinutes: examForm.durationMinutes,
        },
      });
      setExamForm({ examCode: '', title: '', subjectName: '', durationMinutes: 90, startOffsetMinutes: 0 });
      setInfo('Examination scheduled.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create examination.');
    }
  }

  async function handleIssueSetupCode(userId: string) {
    setError(null);
    try {
      const res = await apiRequest<{ setupCode: string; expiresAt: string; username: string; role: string }>(
        `/api/admin/users/${userId}/setup-code`,
        { method: 'POST', body: {} }
      );
      setIssuedSetupBanner(res);
      setInfo(`Single-use setup code issued for ${res.username}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to issue setup code.');
    }
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    setCsrfToken(null);
    setDashboard(null);
    setStage('login');
  }

  const navItems: NavItem[] = useMemo(
    () => [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'exams', label: 'Examinations', icon: GraduationCap, badge: dashboard?.exams.length ?? 0 },
      { id: 'qbank', label: 'Question Bank', icon: BookOpen, badge: qbOverview?.approvedCount ?? 0 },
      { id: 'centres', label: 'Examination Centres', icon: Building2, badge: centreSummary?.totalCentres ?? 0 },
      { id: 'trustees', label: 'Trustees', icon: KeyRound, badge: dashboard?.stats.activeTrustees ?? 0 },
      { id: 'setters', label: 'Question Setters', icon: Users, badge: qbOverview?.settersCount ?? 0 },
      { id: 'reports', label: 'Reports', icon: BarChart3 },
      { id: 'security', label: 'Security Monitoring', icon: ShieldAlert, badge: incidents.length },
      { id: 'audit', label: 'Audit Logs', icon: FileSpreadsheet },
      { id: 'settings', label: 'Settings', icon: Settings },
      { id: 'profile', label: 'Profile', icon: User },
    ],
    [dashboard, qbOverview, centreSummary, incidents.length]
  );

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Administrator"
      userLabel={dashboard ? 'Chief Exam Controller' : undefined}
      navItems={navItems}
      activeNav={nav}
      onSelectNav={(id) => setNav(id as typeof nav)}
      authenticated={stage === 'dashboard'}
      onBack={stage !== 'dashboard' ? onBack : undefined}
      onLogout={stage === 'dashboard' ? handleLogout : undefined}
    >
      {error && (
        <div className="mb-5 rounded-2xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
          {error}
        </div>
      )}
      {info && (
        <div className="mb-5 rounded-2xl border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-800 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300">
          {info}
        </div>
      )}

      {stage === 'login' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <h1 className="text-lg font-semibold">Administrator Sign In</h1>
          <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
            Governance console only. Administrators cannot decrypt question papers or bypass trustee quorum.
          </p>
          {provisionedMfaSecret && (
            <div className="mb-4 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200">
              <strong>Save Authenticator TOTP Secret:</strong>{' '}
              <span className="font-mono font-bold">{provisionedMfaSecret}</span>
            </div>
          )}
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Administrator ID
              </label>
              <input
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="admin.root"
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2.5 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-700 dark:text-zinc-300">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2.5 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {busy ? 'Verifying...' : 'Continue to Authenticator MFA'}
            </button>
          </form>
          {initialSetupAvailable && (
            <div className="mt-4 border-t border-zinc-100 pt-4 text-center dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setStage('initial_setup')}
                className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
              >
                First time here? Set up initial administrator
              </button>
            </div>
          )}
        </div>
      )}

      {stage === 'initial_setup' && initialSetupAvailable && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <h1 className="text-lg font-semibold">Initial Administrator Setup</h1>
          <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
            One-time bootstrap protected by server secret. Permanently disabled after completion.
          </p>
          <form onSubmit={handleInitialAdminSetup} className="space-y-3">
            <input
              type="text"
              required
              placeholder="Administrator ID (e.g. admin.root)"
              value={setupForm.adminId}
              onChange={(e) => setSetupForm({ ...setupForm, adminId: e.target.value })}
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
            />
            <input
              type="email"
              required
              placeholder="Registered Email"
              value={setupForm.email}
              onChange={(e) => setSetupForm({ ...setupForm, email: e.target.value })}
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
            />
            <input
              type="text"
              placeholder="Mobile (Optional, E.164)"
              value={setupForm.phone}
              onChange={(e) => setSetupForm({ ...setupForm, phone: e.target.value })}
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
            />
            <input
              type="password"
              required
              placeholder="Server Bootstrap Secret"
              value={setupForm.bootstrapSecret}
              onChange={(e) => setSetupForm({ ...setupForm, bootstrapSecret: e.target.value })}
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 font-mono text-sm dark:border-zinc-700 dark:bg-zinc-900"
            />
            <input
              type="password"
              required
              minLength={10}
              placeholder="Password (min 10 chars)"
              value={setupForm.newPassword}
              onChange={(e) => setSetupForm({ ...setupForm, newPassword: e.target.value })}
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
            />
            <input
              type="password"
              required
              minLength={10}
              placeholder="Confirm Password"
              value={setupForm.confirmPassword}
              onChange={(e) => setSetupForm({ ...setupForm, confirmPassword: e.target.value })}
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {busy ? 'Bootstrapping...' : 'Complete Initial Setup'}
            </button>
          </form>
        </div>
      )}

      {stage === 'mfa' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-3 flex items-center gap-2">
            <LockKeyhole className="h-5 w-5 text-blue-600 dark:text-blue-400" />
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
              placeholder="000000"
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-3 text-center font-mono text-lg tracking-widest outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700"
            >
              Verify & Enter Console
            </button>
          </form>
        </div>
      )}

      {stage === 'dashboard' && dashboard && (
        <div className="space-y-6">
          {issuedSetupBanner && (
            <div className="rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200">
              <strong>Single-Use Setup Code Issued</strong> for <code>{issuedSetupBanner.username}</code> (
              {issuedSetupBanner.role}):{' '}
              <span className="font-mono font-bold">{issuedSetupBanner.setupCode}</span> · Expires{' '}
              {new Date(issuedSetupBanner.expiresAt).toLocaleString()}
            </div>
          )}

          {nav === 'profile' && <ProfilePanel />}

          {nav === 'dashboard' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-zinc-200 bg-white px-5 py-3.5 text-xs dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-emerald-600" />
                  <span>
                    Health: <strong>{dashboard.systemHealth.status}</strong> · Audit Chain:{' '}
                    <strong>{dashboard.systemHealth.auditChainValid ? 'Verified' : 'INVALID'}</strong> (
                    {dashboard.systemHealth.auditTotalRecords}) · SMS:{' '}
                    <strong>{dashboard.systemHealth.smsProvider}</strong>
                  </span>
                </div>
                <span className="inline-flex items-center gap-1.5 text-zinc-500">
                  <EyeOff className="h-3.5 w-3.5" /> Zero Plaintext Paper Access Enforced
                </span>
              </div>

              <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                {[
                  { label: 'Registered Centres', val: centreSummary?.totalCentres ?? dashboard.stats.totalCentres },
                  { label: 'Active Exams', val: dashboard.stats.activeExams },
                  { label: 'Approved Bank', val: qbOverview?.approvedCount ?? '—' },
                  { label: 'Active Trustees', val: `${dashboard.stats.activeTrustees} / 5` },
                ].map((card) => (
                  <div
                    key={card.label}
                    className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]"
                  >
                    <div className="text-xs text-zinc-500 dark:text-zinc-400">{card.label}</div>
                    <div className="mt-1 text-2xl font-semibold">{card.val}</div>
                  </div>
                ))}
              </div>

              {incidents.some((i) => i.containment_status === 'lockdown_active') && (
                <div className="rounded-2xl border border-red-300 bg-red-50 px-5 py-4 text-sm text-red-900 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200">
                  <strong>EMERGENCY LOCKDOWN ACTIVE:</strong> One or more papers are locked. Encrypted blobs and
                  forensic evidence are preserved; recovery requires 3-of-5 trustee approval.
                </div>
              )}

              <div className="grid gap-6 lg:grid-cols-2">
                <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                  <h2 className="mb-3 text-base font-semibold">Recent Release Requests</h2>
                  <div className="space-y-2.5">
                    {dashboard.releaseRequests.slice(0, 6).map((rr) => (
                      <div
                        key={rr.id}
                        className="flex items-center justify-between rounded-xl border border-zinc-100 p-3 text-xs dark:border-zinc-800"
                      >
                        <div>
                          <div className="font-semibold">
                            <span className="font-mono">{rr.exam_code}</span> · {rr.exam_title}
                          </div>
                          <div className="text-zinc-500">Session: {rr.session_identifier}</div>
                        </div>
                        <StatusBadge
                          tone={
                            rr.status === 'authorized' ? 'success' : rr.status === 'pending' ? 'warning' : 'danger'
                          }
                        >
                          {rr.status} ({rr.approve_count}/{rr.required_approvals})
                        </StatusBadge>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                  <h2 className="mb-3 text-base font-semibold">Recent Security Events</h2>
                  <div className="space-y-2.5">
                    {dashboard.securityAlerts.slice(0, 6).map((al) => (
                      <div
                        key={al.event_id}
                        className="flex items-center justify-between rounded-xl border border-zinc-100 p-3 text-xs dark:border-zinc-800"
                      >
                        <div>
                          <div className="font-mono font-semibold">{al.action}</div>
                          <div className="text-zinc-500">
                            {al.actor_role ?? 'anonymous'} · {new Date(al.timestamp).toLocaleString()}
                          </div>
                        </div>
                        <StatusBadge tone="danger">{al.result}</StatusBadge>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {nav === 'exams' && (
            <div className="space-y-6">
              <div className="grid gap-6 lg:grid-cols-2">
                <form
                  onSubmit={handleCreateExam}
                  className="space-y-3 rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
                >
                  <h2 className="text-base font-semibold">Schedule New Examination</h2>
                  <input
                    required
                    placeholder="Exam Code (e.g. SEC-501)"
                    value={examForm.examCode}
                    onChange={(e) => setExamForm({ ...examForm, examCode: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <input
                    required
                    placeholder="Examination Title"
                    value={examForm.title}
                    onChange={(e) => setExamForm({ ...examForm, title: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <div className="grid grid-cols-2 gap-3">
                    <input
                      required
                      placeholder="Subject"
                      value={examForm.subjectName}
                      onChange={(e) => setExamForm({ ...examForm, subjectName: e.target.value })}
                      className="rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    />
                    <input
                      type="number"
                      min={10}
                      max={480}
                      value={examForm.durationMinutes}
                      onChange={(e) => setExamForm({ ...examForm, durationMinutes: Number(e.target.value) })}
                      className="rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                  <button
                    type="submit"
                    className="rounded-xl bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
                  >
                    Create Examination
                  </button>
                </form>

                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setError(null);
                    try {
                      await apiRequest('/api/admin/release-requests', {
                        method: 'POST',
                        body: releaseForm,
                      });
                      setReleaseForm((p) => ({ ...p, sessionIdentifier: '' }));
                      setInfo('Release request issued to 5 independent trustees.');
                      await loadDashboard();
                    } catch (err) {
                      setError(err instanceof ApiError ? err.message : 'Failed to create release request.');
                    }
                  }}
                  className="space-y-3 rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
                >
                  <h2 className="text-base font-semibold">Create Trustee Release Request</h2>
                  <p className="text-xs text-zinc-500">
                    Requires 3-of-5 independent trustee approvals before candidates or offline centres can unlock papers.
                  </p>
                  <select
                    value={releaseForm.examId}
                    onChange={(e) => setReleaseForm({ ...releaseForm, examId: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  >
                    {dashboard.exams.map((ex) => (
                      <option key={ex.id} value={ex.id}>
                        {ex.exam_code} — {ex.title}
                      </option>
                    ))}
                  </select>
                  <input
                    required
                    placeholder="Session Identifier (e.g. EVENING-2026)"
                    value={releaseForm.sessionIdentifier}
                    onChange={(e) => setReleaseForm({ ...releaseForm, sessionIdentifier: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <button
                    type="submit"
                    className="rounded-xl bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
                  >
                    Issue Release Request
                  </button>
                </form>
              </div>

              <div className="overflow-x-auto rounded-2xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-[#17191e]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="px-5 py-3">Exam</th>
                      <th className="px-5 py-3">Duration</th>
                      <th className="px-5 py-3">Paper Version</th>
                      <th className="px-5 py-3">Paper State</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                    {dashboard.exams.map((ex) => (
                      <tr key={ex.id}>
                        <td className="px-5 py-3">
                          <div className="font-medium">{ex.title}</div>
                          <div className="font-mono text-xs text-zinc-500">{ex.exam_code}</div>
                        </td>
                        <td className="px-5 py-3 text-xs">{ex.duration_minutes} mins</td>
                        <td className="px-5 py-3 font-mono text-xs">
                          {ex.current_paper_version ? `v${ex.current_paper_version}` : 'Not generated'}
                        </td>
                        <td className="px-5 py-3">
                          <StatusBadge
                            tone={
                              ex.paper_lifecycle_state === 'LOCKDOWN'
                                ? 'danger'
                                : ex.paper_lifecycle_state === 'RELEASE_AUTHORIZED' ||
                                    ex.paper_lifecycle_state === 'ACTIVE'
                                  ? 'success'
                                  : 'neutral'
                            }
                          >
                            {ex.paper_lifecycle_state ?? 'DRAFT'}
                          </StatusBadge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {nav === 'qbank' && (
            <div className="space-y-6">
              {qbOverview && (
                <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
                  <div className="rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Submissions</div>
                    <div className="mt-1 text-xl font-semibold">
                      {qbOverview.totalSubmissions} / {qbOverview.maxTotalCapacity}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Approved</div>
                    <div className="mt-1 text-xl font-semibold text-emerald-600 dark:text-emerald-400">
                      {qbOverview.approvedCount} / {qbOverview.minApprovedBankTarget}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Pending Review</div>
                    <div className="mt-1 text-xl font-semibold text-blue-600 dark:text-blue-400">
                      {qbOverview.submittedCount}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Rejected / Archived</div>
                    <div className="mt-1 text-xl font-semibold">
                      {qbOverview.rejectedCount} / {qbOverview.archivedCount}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Topics</div>
                    <div className="mt-1 text-xl font-semibold">{qbOverview.topicsCount} / 10</div>
                  </div>
                </div>
              )}

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-4 dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold">90-Question Paper Generation (10 Topics × 9 Questions)</h2>
                    <p className="text-xs text-zinc-500">
                      90 marks total · max 6 questions per setter · minimum 15 distinct setters · AES-256-GCM sealed.
                    </p>
                  </div>
                  {(!qbOverview || qbOverview.topicsCount < 10) && (
                    <button
                      type="button"
                      onClick={async () => {
                        await apiRequest('/api/admin/topics/init', { method: 'POST', body: {} });
                        await loadScalePanels();
                      }}
                      className="rounded-xl border border-zinc-200 px-3 py-1.5 text-xs font-medium dark:border-zinc-700"
                    >
                      Initialize 10 Topics
                    </button>
                  )}
                </div>

                {qbOverview && (
                  <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5 text-xs">
                    {qbOverview.topicsBreakdown.map((t) => (
                      <div key={t.topicId} className="rounded-xl border border-zinc-100 p-3 dark:border-zinc-800">
                        <div className="font-mono font-semibold">{t.code}</div>
                        <div className="truncate text-zinc-500">{t.name}</div>
                        <div className="mt-1 font-medium">
                          {t.approved} approved / {t.total}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-3">
                  <select
                    value={genExamId}
                    onChange={(e) => setGenExamId(e.target.value)}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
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
                        setInfo(
                          `Generated validated 90-question paper v${res.validationReport.versionNumber} (${res.validationReport.distinctSetters} setters).`
                        );
                        await loadDashboard();
                      } catch (err) {
                        setError(err instanceof ApiError ? err.message : 'Paper generation failed.');
                      }
                    }}
                    className="rounded-xl bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
                  >
                    Generate Validated 90-Q Paper
                  </button>
                </div>

                {genReport && (
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-200">
                    <strong>Validation Report:</strong> {genReport.totalQuestions} Questions · {genReport.totalMarks}{' '}
                    Marks · {genReport.distinctTopics} Topics · {genReport.distinctSetters} Distinct Setters (Max{' '}
                    {genReport.maxQuestionsByAnySetter}/setter) · Status: <strong>VALID</strong>
                  </div>
                )}
              </div>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-4 dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-base font-semibold">Question Review Queue (Paginated)</h2>
                  <div className="flex flex-wrap gap-2">
                    <div className="relative">
                      <Search className="absolute top-2.5 left-3 h-3.5 w-3.5 text-zinc-400" />
                      <input
                        value={qSearch}
                        onChange={(e) => {
                          setQSearch(e.target.value);
                          setQPage(0);
                          void loadQuestionsPanel(0, e.target.value, qStatusFilter);
                        }}
                        placeholder="Search code, text, setter..."
                        className="rounded-xl border border-zinc-200 bg-zinc-50 py-1.5 pr-3 pl-8 text-xs dark:border-zinc-700 dark:bg-zinc-900"
                      />
                    </div>
                    <select
                      value={qStatusFilter}
                      onChange={(e) => {
                        const s = e.target.value as typeof qStatusFilter;
                        setQStatusFilter(s);
                        setQPage(0);
                        void loadQuestionsPanel(0, qSearch, s);
                      }}
                      className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs dark:border-zinc-700 dark:bg-zinc-900"
                    >
                      <option value="">All Statuses</option>
                      <option value="submitted">Pending Review</option>
                      <option value="approved">Approved</option>
                      <option value="rejected">Rejected</option>
                      <option value="archived">Archived</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {bankQuestions.map((q) => (
                    <div
                      key={q.id}
                      className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-zinc-100 p-3.5 text-xs dark:border-zinc-800"
                    >
                      <div className="max-w-2xl space-y-1">
                        <div className="font-mono font-semibold">
                          {q.question_code} · {q.topic_code} · {q.setter_code}
                        </div>
                        <div className="text-sm text-zinc-800 dark:text-zinc-200">{q.question_text}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        <StatusBadge
                          tone={
                            q.approval_status === 'approved'
                              ? 'success'
                              : q.approval_status === 'rejected'
                                ? 'danger'
                                : 'warning'
                          }
                        >
                          {q.approval_status}
                        </StatusBadge>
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
                            className="rounded-lg border border-zinc-200 px-2.5 py-1 capitalize hover:bg-zinc-50 dark:border-zinc-700 dark:hover:bg-zinc-800"
                          >
                            {dec}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="flex items-center justify-between pt-2 text-xs text-zinc-500">
                  <span>Page {qPage + 1}</span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={qPage === 0}
                      onClick={() => {
                        const next = Math.max(0, qPage - 1);
                        setQPage(next);
                        void loadQuestionsPanel(next, qSearch, qStatusFilter);
                      }}
                      className="rounded-lg border border-zinc-200 px-3 py-1 disabled:opacity-40 dark:border-zinc-700"
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={bankQuestions.length < 25}
                      onClick={() => {
                        const next = qPage + 1;
                        setQPage(next);
                        void loadQuestionsPanel(next, qSearch, qStatusFilter);
                      }}
                      className="rounded-lg border border-zinc-200 px-3 py-1 disabled:opacity-40 dark:border-zinc-700"
                    >
                      Next
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {nav === 'centres' && (
            <div className="space-y-6">
              {centreSummary && (
                <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Total Centres</div>
                    <div className="mt-1 text-2xl font-semibold">
                      {centreSummary.totalCentres} / {centreSummary.maxCentres}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Online (80%)</div>
                    <div className="mt-1 text-2xl font-semibold">{centreSummary.onlineCentres} / 400</div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">Offline-Capable (20%)</div>
                    <div className="mt-1 text-2xl font-semibold text-blue-600 dark:text-blue-400">
                      {centreSummary.offlineCapableCentres} / 100
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500">500-Centre Split</div>
                    <div className="mt-2">
                      <StatusBadge tone={centreSummary.is500CentreSplitCompliant ? 'success' : 'neutral'}>
                        {centreSummary.is500CentreSplitCompliant ? '400/100 Compliant' : 'Custom'}
                      </StatusBadge>
                    </div>
                  </div>
                </div>
              )}

              {issuedCredSecret && (
                <div className="rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900 space-y-1 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200">
                  <div className="font-semibold">Unique Credential Issued for {issuedCredSecret.centreCode}</div>
                  <div className="break-all font-mono">Secret: {issuedCredSecret.rawSecret}</div>
                  {issuedCredSecret.offlineCertB64 && (
                    <div className="break-all font-mono">Offline Cert: {issuedCredSecret.offlineCertB64}</div>
                  )}
                </div>
              )}

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-4 dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-base font-semibold">Centre Registry (Paginated)</h2>
                  <div className="flex flex-wrap gap-2">
                    <div className="relative">
                      <Search className="absolute top-2.5 left-3 h-3.5 w-3.5 text-zinc-400" />
                      <input
                        value={centreSearch}
                        onChange={(e) => {
                          setCentreSearch(e.target.value);
                          setCentrePage(0);
                          void loadCentresPanel(0, e.target.value, centreModeFilter);
                        }}
                        placeholder="Search code, name, city..."
                        className="rounded-xl border border-zinc-200 bg-zinc-50 py-1.5 pr-3 pl-8 text-xs dark:border-zinc-700 dark:bg-zinc-900"
                      />
                    </div>
                    <select
                      value={centreModeFilter}
                      onChange={(e) => {
                        const m = e.target.value as typeof centreModeFilter;
                        setCentreModeFilter(m);
                        setCentrePage(0);
                        void loadCentresPanel(0, centreSearch, m);
                      }}
                      className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs dark:border-zinc-700 dark:bg-zinc-900"
                    >
                      <option value="">All Modes</option>
                      <option value="ONLINE">ONLINE</option>
                      <option value="OFFLINE_CAPABLE">OFFLINE_CAPABLE</option>
                    </select>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-zinc-200 text-zinc-500 dark:border-zinc-800">
                      <tr>
                        <th className="py-2">Code</th>
                        <th className="py-2">Centre</th>
                        <th className="py-2">Mode</th>
                        <th className="py-2">Status</th>
                        <th className="py-2 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                      {managedCentres.map((c) => (
                        <tr key={c.id}>
                          <td className="py-2.5 font-mono font-medium">{c.code}</td>
                          <td className="py-2.5">
                            {c.name} · <span className="text-zinc-500">{c.location}</span>
                          </td>
                          <td className="py-2.5">
                            <StatusBadge tone={c.connectivity_mode === 'OFFLINE_CAPABLE' ? 'warning' : 'neutral'}>
                              {c.connectivity_mode}
                            </StatusBadge>
                          </td>
                          <td className="py-2.5">
                            <StatusBadge tone={c.status === 'active' ? 'success' : 'danger'}>{c.status}</StatusBadge>
                          </td>
                          <td className="py-2.5 text-right space-x-1.5">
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
                              className="rounded-lg border border-zinc-200 px-2 py-1 dark:border-zinc-700"
                            >
                              Toggle Mode
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                const cred = await apiRequest<NonNullable<typeof issuedCredSecret>>(
                                  `/api/admin/centres/${c.id}/credentials`,
                                  { method: 'POST', body: {} }
                                );
                                setIssuedCredSecret(cred);
                                await loadScalePanels();
                              }}
                              className="rounded-lg bg-blue-600 px-2 py-1 text-white"
                            >
                              Issue Credential
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="flex items-center justify-between pt-2 text-xs text-zinc-500">
                  <span>Page {centrePage + 1}</span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={centrePage === 0}
                      onClick={() => {
                        const next = Math.max(0, centrePage - 1);
                        setCentrePage(next);
                        void loadCentresPanel(next, centreSearch, centreModeFilter);
                      }}
                      className="rounded-lg border border-zinc-200 px-3 py-1 disabled:opacity-40 dark:border-zinc-700"
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={managedCentres.length < 50}
                      onClick={() => {
                        const next = centrePage + 1;
                        setCentrePage(next);
                        void loadCentresPanel(next, centreSearch, centreModeFilter);
                      }}
                      className="rounded-lg border border-zinc-200 px-3 py-1 disabled:opacity-40 dark:border-zinc-700"
                    >
                      Next
                    </button>
                  </div>
                </div>
              </div>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-4 dark:border-zinc-800 dark:bg-[#17191e]">
                <div>
                  <h2 className="text-base font-semibold">Offline Release Authorization (Max 200 Bytes Ed25519)</h2>
                  <p className="text-xs text-zinc-500">
                    Issues a 137-byte binary / 183-byte base64url signed authorization strictly to OFFLINE_CAPABLE
                    centres after 3-of-5 trustee quorum. Note: disconnected centres honour revocation/lockdown on sync.
                  </p>
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  <select
                    value={offlineIssueForm.examId}
                    onChange={(e) => setOfflineIssueForm({ ...offlineIssueForm, examId: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  >
                    {dashboard.exams.map((ex) => (
                      <option key={ex.id} value={ex.id}>
                        {ex.exam_code}
                      </option>
                    ))}
                  </select>
                  <select
                    value={offlineIssueForm.centreId}
                    onChange={(e) => setOfflineIssueForm({ ...offlineIssueForm, centreId: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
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
                          `Offline payload issued: ${res.rawBytesLength}B raw / ${res.serializedBytesLength}B serialized (<=200B).`
                        );
                        await loadScalePanels();
                      } catch (err) {
                        setError(err instanceof ApiError ? err.message : 'Offline release issue failed.');
                      }
                    }}
                    className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                  >
                    Issue &lt;=200B Offline Token
                  </button>
                </div>

                {issuedOfflinePayload && (
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-200">
                    <div>
                      <strong>Size:</strong> {issuedOfflinePayload.rawBytesLength}B binary ·{' '}
                      {issuedOfflinePayload.serializedBytesLength}B base64url (limit 200B)
                    </div>
                    <div className="mt-1 break-all font-mono">{issuedOfflinePayload.payloadB64u}</div>
                  </div>
                )}
              </div>
            </div>
          )}

          {nav === 'trustees' && (
            <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
              <h2 className="mb-4 text-base font-semibold">Five Independent Trustees</h2>
              <table className="w-full text-left text-sm">
                <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
                  <tr>
                    <th className="py-2">Slot</th>
                    <th className="py-2">Trustee</th>
                    <th className="py-2">Status</th>
                    <th className="py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                  {dashboard.trustees.map((t) => (
                    <tr key={t.id}>
                      <td className="py-3 font-mono text-xs">#{t.slot_number}</td>
                      <td className="py-3">
                        <div className="font-medium">{t.full_name}</div>
                        <div className="font-mono text-xs text-zinc-500">{t.username}</div>
                      </td>
                      <td className="py-3">
                        <StatusBadge tone={t.trustee_status === 'active' ? 'success' : 'danger'}>
                          {t.trustee_status}
                        </StatusBadge>
                      </td>
                      <td className="py-3 text-right space-x-2">
                        {t.user_id && (
                          <button
                            type="button"
                            onClick={() => handleIssueSetupCode(t.user_id!)}
                            className="rounded-lg border border-zinc-200 px-2.5 py-1 text-xs dark:border-zinc-700"
                          >
                            Issue Setup Code
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={async () => {
                            await apiRequest(`/api/admin/trustees/${t.id}/status`, {
                              method: 'PATCH',
                              body: { status: t.trustee_status === 'active' ? 'suspended' : 'active' },
                            });
                            await loadDashboard();
                          }}
                          className="rounded-lg border border-zinc-200 px-2.5 py-1 text-xs dark:border-zinc-700"
                        >
                          {t.trustee_status === 'active' ? 'Suspend' : 'Activate'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {nav === 'setters' && (
            <div className="grid gap-6 lg:grid-cols-2">
              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-3 dark:border-zinc-800 dark:bg-[#17191e]">
                <h2 className="text-base font-semibold">Register Independent Setter (Max 45)</h2>
                <p className="text-xs text-zinc-500">
                  Leave password blank to generate a single-use first-time setup code.
                </p>
                <div className="grid gap-2.5 sm:grid-cols-2 text-xs">
                  <input
                    placeholder="Setter Code (SET-46)"
                    value={setterForm.setterCode}
                    onChange={(e) => setSetterForm({ ...setterForm, setterCode: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <input
                    placeholder="Username"
                    value={setterForm.username}
                    onChange={(e) => setSetterForm({ ...setterForm, username: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <input
                    placeholder="Full Name"
                    value={setterForm.fullName}
                    onChange={(e) => setSetterForm({ ...setterForm, fullName: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <input
                    placeholder="Phone (+91...)"
                    value={setterForm.phone}
                    onChange={(e) => setSetterForm({ ...setterForm, phone: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <input
                    placeholder="Specialty"
                    value={setterForm.subjectSpecialty}
                    onChange={(e) => setSetterForm({ ...setterForm, subjectSpecialty: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <input
                    type="password"
                    placeholder="Optional Password (or Setup Code)"
                    value={setterForm.password}
                    onChange={(e) => setSetterForm({ ...setterForm, password: e.target.value })}
                    className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    setError(null);
                    try {
                      const payload = {
                        ...setterForm,
                        password: setterForm.password.trim() || undefined,
                      };
                      const res = await apiRequest<{
                        username: string;
                        setupCode?: string;
                        setupExpiresAt?: string;
                      }>('/api/admin/setters', { method: 'POST', body: payload });
                      if (res.setupCode && res.setupExpiresAt) {
                        setIssuedSetupBanner({
                          username: res.username,
                          role: 'setter',
                          setupCode: res.setupCode,
                          expiresAt: res.setupExpiresAt,
                        });
                      }
                      setSetterForm({
                        username: '',
                        fullName: '',
                        phone: '',
                        password: '',
                        setterCode: '',
                        subjectSpecialty: '',
                      });
                      setInfo('Setter registered.');
                      await loadScalePanels();
                    } catch (err) {
                      setError(err instanceof ApiError ? err.message : 'Failed to register setter.');
                    }
                  }}
                  className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                >
                  Register Setter
                </button>
              </div>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                <h2 className="mb-3 text-base font-semibold">45 Question Setters ({settersList.length})</h2>
                <div className="max-h-96 space-y-2 overflow-y-auto text-xs">
                  {settersList.map((s) => (
                    <div
                      key={s.setter_id}
                      className="flex items-center justify-between rounded-xl border border-zinc-100 p-2.5 dark:border-zinc-800"
                    >
                      <div>
                        <span className="font-mono font-semibold">{s.setter_code}</span> · {s.full_name} (
                        {s.total_submissions}/75)
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleIssueSetupCode(s.user_id)}
                          className="rounded-lg border border-zinc-200 px-2 py-0.5 dark:border-zinc-700"
                        >
                          Setup Code
                        </button>
                        <StatusBadge tone={s.status === 'active' ? 'success' : 'danger'}>{s.status}</StatusBadge>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {nav === 'reports' && reports && (
            <div className="space-y-6">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Operational &amp; Security Reports</h1>
                <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                  Generated {new Date(reports.generatedAt).toLocaleString()} · Metadata only.
                </p>
              </div>
              <div className="overflow-x-auto rounded-2xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-[#17191e]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="px-5 py-3">Exam</th>
                      <th className="px-5 py-3">Assigned</th>
                      <th className="px-5 py-3">Present</th>
                      <th className="px-5 py-3">Submitted (Auto)</th>
                      <th className="px-5 py-3">Paper State</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                    {reports.examSummaries.map((ex) => (
                      <tr key={ex.id}>
                        <td className="px-5 py-3">
                          <div className="font-medium">{ex.title}</div>
                          <div className="font-mono text-xs text-zinc-500">{ex.exam_code}</div>
                        </td>
                        <td className="px-5 py-3 text-xs">{ex.assigned_students}</td>
                        <td className="px-5 py-3 text-xs">{ex.present_students}</td>
                        <td className="px-5 py-3 text-xs">
                          {ex.submitted_count} ({ex.auto_submitted_count} auto)
                        </td>
                        <td className="px-5 py-3">
                          <StatusBadge tone={ex.paper_lifecycle_state === 'LOCKDOWN' ? 'danger' : 'info'}>
                            {ex.paper_lifecycle_state ?? 'DRAFT'}
                          </StatusBadge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {nav === 'security' && (
            <div className="space-y-6">
              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-4 dark:border-zinc-800 dark:bg-[#17191e]">
                <h2 className="text-base font-semibold">Suspected Paper Leak &amp; Watermark Attribution</h2>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setError(null);
                    setBusy(true);
                    try {
                      const res = await apiRequest<NonNullable<typeof detectResult>>('/api/admin/security/detect-paper', {
                        method: 'POST',
                        body: { query: detectQuery, triggerLockdownOnMatch },
                      });
                      setDetectResult(res);
                      if (res.lockdownTriggered) await loadDashboard();
                    } catch (err) {
                      setError(err instanceof ApiError ? err.message : 'Detection failed.');
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="space-y-3"
                >
                  <div className="flex flex-wrap gap-3">
                    <input
                      required
                      minLength={4}
                      value={detectQuery}
                      onChange={(e) => setDetectQuery(e.target.value)}
                      placeholder="Forensic watermark tag (e.g. A1B2C3D4E5F60718-Q1) or SHA-256 digest"
                      className="flex-1 rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900"
                    />
                    <button
                      type="submit"
                      disabled={busy}
                      className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                    >
                      Trace / Detect
                    </button>
                  </div>
                  <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400">
                    <input
                      type="checkbox"
                      checked={triggerLockdownOnMatch}
                      onChange={(e) => setTriggerLockdownOnMatch(e.target.checked)}
                    />
                    Trigger Emergency Lockdown automatically on confirmed match
                  </label>
                </form>

                {detectResult && (
                  <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 text-xs dark:border-zinc-700 dark:bg-zinc-900">
                    <strong>
                      {detectResult.matched
                        ? `Match Detected (${detectResult.matchType})`
                        : 'No matching paper or watermark found'}
                    </strong>
                    {detectResult.attribution && (
                      <div className="mt-1">
                        Student: {detectResult.attribution.studentName} ({detectResult.attribution.registrationNumber}) ·
                        Centre {detectResult.attribution.centreCode}
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div className="grid gap-6 md:grid-cols-2">
                <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-3 dark:border-zinc-800 dark:bg-[#17191e]">
                  <h2 className="text-base font-semibold">Cryptographic Paper Integrity Scan</h2>
                  <button
                    type="button"
                    onClick={async () => {
                      const res = await apiRequest<{ scanned: number; results: typeof scanResults }>(
                        '/api/admin/security/integrity-scan',
                        { method: 'POST', body: {} }
                      );
                      setScanResults(res.results);
                      setInfo(`Scanned ${res.scanned} active encrypted paper(s).`);
                      await loadDashboard();
                    }}
                    className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
                  >
                    Run Integrity Scan
                  </button>
                  {scanResults.map((sr) => (
                    <div key={sr.examId} className="flex justify-between text-xs">
                      <span className="font-mono">{sr.examCode ?? sr.examId}</span>
                      <StatusBadge tone={sr.valid ? 'success' : 'danger'}>
                        {sr.valid ? 'INTACT' : 'LOCKED'}
                      </StatusBadge>
                    </div>
                  ))}
                </div>

                <div className="rounded-2xl border border-red-200 bg-white p-6 space-y-3 dark:border-red-900/60 dark:bg-[#17191e]">
                  <h2 className="text-base font-semibold text-red-700 dark:text-red-400">Manual Emergency Lockdown</h2>
                  <select
                    value={lockdownForm.examId}
                    onChange={(e) => setLockdownForm({ ...lockdownForm, examId: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  >
                    {dashboard.exams.map((ex) => (
                      <option key={ex.id} value={ex.id}>
                        {ex.exam_code} ({ex.paper_lifecycle_state ?? 'DRAFT'})
                      </option>
                    ))}
                  </select>
                  <input
                    required
                    minLength={5}
                    placeholder="Lockdown justification..."
                    value={lockdownForm.reason}
                    onChange={(e) => setLockdownForm({ ...lockdownForm, reason: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  />
                  <button
                    type="button"
                    disabled={!lockdownForm.examId || lockdownForm.reason.trim().length < 5}
                    onClick={() => setConfirmLockdownOpen(true)}
                    className="rounded-xl bg-red-600 px-4 py-2 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-50"
                  >
                    Activate Emergency Lockdown
                  </button>
                </div>
              </div>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 space-y-3 dark:border-zinc-800 dark:bg-[#17191e]">
                <h2 className="text-base font-semibold">Security Incidents ({incidents.length})</h2>
                {incidents.map((inc) => (
                  <div
                    key={inc.incident_id}
                    className="rounded-xl border border-zinc-100 p-4 text-xs space-y-2 dark:border-zinc-800"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold">{inc.incident_id}</span>
                        <StatusBadge tone={inc.severity === 'CRITICAL' ? 'danger' : 'warning'}>
                          {inc.severity} (Risk {inc.risk_score})
                        </StatusBadge>
                        <StatusBadge tone="neutral">{inc.investigation_status}</StatusBadge>
                      </div>
                      <span className="text-zinc-400">{new Date(inc.created_at).toLocaleString()}</span>
                    </div>
                    <p className="text-sm">{inc.reason}</p>
                    {inc.investigation_status !== 'resolved' && inc.investigation_status !== 'compromised_replaced' && (
                      <div className="flex flex-wrap gap-2 pt-2">
                        <input
                          placeholder="Investigation notes..."
                          value={investigationNotes[inc.incident_id] ?? ''}
                          onChange={(e) =>
                            setInvestigationNotes({ ...investigationNotes, [inc.incident_id]: e.target.value })
                          }
                          className="flex-1 rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
                        />
                        {inc.investigation_status === 'open' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await apiRequest(`/api/admin/security/incidents/${inc.incident_id}/investigate`, {
                                method: 'POST',
                                body: {
                                  notes: investigationNotes[inc.incident_id] || 'Investigation started by admin.',
                                },
                              });
                              await loadDashboard();
                            }}
                            className="rounded-xl border border-zinc-200 px-3 py-1.5 dark:border-zinc-700"
                          >
                            Investigate
                          </button>
                        )}
                        {inc.investigation_status !== 'recovery_pending' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await apiRequest(`/api/admin/security/incidents/${inc.incident_id}/request-recovery`, {
                                method: 'POST',
                                body: {
                                  outcomeSummary:
                                    investigationNotes[inc.incident_id] ||
                                    'Submitted for 3-of-5 independent trustee recovery quorum.',
                                },
                              });
                              await loadDashboard();
                            }}
                            className="rounded-xl bg-blue-600 px-3 py-1.5 text-white"
                          >
                            Request 3/5 Trustee Recovery
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              <ConfirmDialog
                open={confirmLockdownOpen}
                title="Activate Emergency Lockdown?"
                description="This will immediately lock the examination paper, revoke all active student access tokens, and require 3-of-5 independent trustee recovery approvals to unlock. Encrypted files and forensic evidence will be preserved."
                confirmLabel="Trigger Emergency Lockdown"
                tone="danger"
                busy={busy}
                onCancel={() => setConfirmLockdownOpen(false)}
                onConfirm={async () => {
                  setConfirmLockdownOpen(false);
                  setBusy(true);
                  try {
                    const res = await apiRequest<{ incidentId: string }>('/api/admin/security/lockdown', {
                      method: 'POST',
                      body: lockdownForm,
                    });
                    setLockdownForm((p) => ({ ...p, reason: '' }));
                    setInfo(`Emergency lockdown activated (${res.incidentId}).`);
                    await loadDashboard();
                  } catch (err) {
                    setError(err instanceof ApiError ? err.message : 'Lockdown failed.');
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            </div>
          )}

          {nav === 'audit' && (
            <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold">Tamper-Evident Audit Trail</h2>
                  <p className="text-xs text-zinc-500">SHA-256 hash-chained append-only records.</p>
                </div>
                <StatusBadge tone={dashboard.systemHealth.auditChainValid ? 'success' : 'danger'}>
                  {dashboard.systemHealth.auditChainValid ? 'Hash Chain Valid' : 'Chain Broken'}
                </StatusBadge>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-200 text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="py-2">Time</th>
                      <th className="py-2">Role</th>
                      <th className="py-2">Action</th>
                      <th className="py-2">Result</th>
                      <th className="py-2">Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                    {auditLogs.map((log) => (
                      <tr key={log.id}>
                        <td className="py-2 text-zinc-500">{new Date(log.timestamp).toLocaleString()}</td>
                        <td className="py-2">{log.actor_role ?? 'system'}</td>
                        <td className="py-2 font-mono">{log.action}</td>
                        <td className="py-2">
                          <StatusBadge tone={log.result === 'success' ? 'success' : 'danger'}>{log.result}</StatusBadge>
                        </td>
                        <td className="py-2 font-mono text-zinc-500">{log.entry_hash.slice(0, 16)}...</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {nav === 'settings' && (
            <div className="space-y-6">
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  await apiRequest('/api/admin/policies/otp', { method: 'PUT', body: policyForm });
                  setInfo('OTP security policy saved.');
                  await loadDashboard();
                }}
                className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
              >
                <h2 className="mb-4 text-base font-semibold">SMS OTP Security Policy</h2>
                <div className="grid gap-4 md:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                      OTP TTL (sec)
                    </label>
                    <input
                      type="number"
                      min={60}
                      max={900}
                      value={policyForm.ttlSeconds}
                      onChange={(e) => setPolicyForm({ ...policyForm, ttlSeconds: Number(e.target.value) })}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                      Max Attempts
                    </label>
                    <input
                      type="number"
                      min={3}
                      max={10}
                      value={policyForm.maxAttempts}
                      onChange={(e) => setPolicyForm({ ...policyForm, maxAttempts: Number(e.target.value) })}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                      Resend Cooldown (sec)
                    </label>
                    <input
                      type="number"
                      min={10}
                      max={300}
                      value={policyForm.resendCooldownSeconds}
                      onChange={(e) =>
                        setPolicyForm({ ...policyForm, resendCooldownSeconds: Number(e.target.value) })
                      }
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  className="mt-4 rounded-xl bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
                >
                  Save OTP Policy
                </button>
              </form>
              <AccountSettingsPanel />
            </div>
          )}
        </div>
      )}
    </PortalShell>
  );
}
