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
  const [tab, setTab] = useState<'overview' | 'incidents' | 'operations' | 'users' | 'audit'>('overview');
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
    const [auditRes, incRes] = await Promise.all([
      apiRequest<{
        logs: Array<{ id: number; timestamp: string; actor_role: string | null; action: string; result: string; entry_hash: string }>;
      }>('/api/admin/audit-logs?limit=40'),
      apiRequest<{ incidents: typeof incidents }>('/api/admin/security/incidents'),
    ]);
    setAuditLogs(auditRes.logs);
    setIncidents(incRes.incidents);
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
      const res = await apiRequest<{ scanned: number; results: Array<{ valid: boolean }> }>(
        '/api/admin/security/integrity-scan',
        { method: 'POST', body: {} }
      );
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
