import React, { useEffect, useMemo, useState } from 'react';
import {
  BarChart3,
  Check,
  FileCheck2,
  KeyRound,
  LayoutDashboard,
  LockKeyhole,
  Settings,
  Shield,
  ShieldAlert,
  User,
  X,
} from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge, type NavItem } from '../components/PortalShell.tsx';
import { AccountSettingsPanel, ProfilePanel } from '../components/AccountPanels.tsx';

interface TrusteeDashboard {
  trustee: { id: string; slotNumber: number; status: string };
  requests: Array<{
    id: string;
    examCode: string;
    examTitle: string;
    subjectName: string;
    scheduledStart: string;
    scheduledEnd: string;
    versionNumber: number;
    paperSha256: string;
    sessionIdentifier: string;
    status: string;
    requiredApprovals: number;
    approveCount: number;
    rejectCount: number;
    remainingApprovals: number;
    expiresAt: string;
    myDecision: string | null;
    myVotedAt: string | null;
    integrityVerified: boolean;
  }>;
  history: Array<{
    id: string;
    release_request_id: string;
    decision: string;
    comment: string | null;
    voted_at: string;
    paper_sha256: string;
    exam_code: string;
    exam_title: string;
  }>;
  recoveryIncidents?: Array<{
    incident_id: string;
    severity: string;
    exam_code: string | null;
    exam_title: string | null;
    version_number: number | null;
    lifecycle_state: string | null;
    reason: string;
    containment_status: string;
    investigation_status: string;
    investigation_outcome: string | null;
    my_recovery_decision: string | null;
    reauth_votes: number;
    replace_votes: number;
    created_at: string;
  }>;
}

export function TrusteePortal({ onBack }: { onBack: () => void }) {
  const [stage, setStage] = useState<'login' | 'setup' | 'mfa' | 'dashboard'>('login');
  const [nav, setNav] = useState<'dashboard' | 'trustees' | 'reports' | 'security' | 'profile' | 'settings'>(
    'dashboard'
  );
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [setupForm, setSetupForm] = useState({
    trusteeId: '',
    setupCode: '',
    newPassword: '',
    confirmPassword: '',
  });
  const [totpCode, setTotpCode] = useState('');
  const [comments, setComments] = useState<Record<string, string>>({});
  const [dashboard, setDashboard] = useState<TrusteeDashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function loadDashboard() {
    const data = await apiRequest<TrusteeDashboard>('/api/trustee/dashboard');
    setDashboard(data);
    setStage('dashboard');
  }

  useEffect(() => {
    apiRequest<{ role: string; mfaVerified: boolean }>('/api/auth/me')
      .then((me) => {
        if (me.role === 'trustee' && me.mfaVerified) loadDashboard();
      })
      .catch(() => {});
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ stage: string }>('/api/auth/trustee/login', {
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
      await apiRequest('/api/auth/trustee/verify-mfa', {
        method: 'POST',
        body: { totpCode },
      });
      setTotpCode('');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'MFA verification failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleVote(requestId: string, decision: 'approve' | 'reject') {
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ status: string; approveCount: number; requiredApprovals: number }>(
        `/api/trustee/release-requests/${requestId}/vote`,
        {
          method: 'POST',
          body: { decision, comment: comments[requestId] || undefined },
        }
      );
      setInfo(
        `Immutable vote '${decision}' recorded. Quorum: ${res.approveCount}/${res.requiredApprovals} (${res.status}).`
      );
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Vote submission failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRecoveryVote(incidentId: string, decision: 'reauthorize' | 'replace_compromised') {
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ paperState: string; reauthorizeCount: number; replaceCompromisedCount: number }>(
        `/api/trustee/incidents/${incidentId}/recovery-vote`,
        { method: 'POST', body: { decision } }
      );
      setInfo(
        `Recovery vote recorded (${decision}). Reauthorize: ${res.reauthorizeCount}/3 · Replace: ${res.replaceCompromisedCount}/3 · State: ${res.paperState}`
      );
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Recovery vote failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFirstTimeSetup(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (setupForm.newPassword !== setupForm.confirmPassword) {
      setError('Password and confirmation do not match.');
      return;
    }
    setBusy(true);
    try {
      await apiRequest('/api/auth/trustee/setup-password', {
        method: 'POST',
        body: setupForm,
      });
      setIdentifier(setupForm.trusteeId.trim());
      setPassword('');
      setSetupForm({ trusteeId: '', setupCode: '', newPassword: '', confirmPassword: '' });
      setStage('login');
      setInfo('Trustee password activated. Sign in with your Trustee ID and new password.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Trustee password setup failed.');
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

  const navItems: NavItem[] = useMemo(
    () => [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      {
        id: 'trustees',
        label: 'Release Approvals',
        icon: KeyRound,
        badge: dashboard?.requests.filter((r) => r.status === 'pending' && !r.myDecision).length ?? 0,
      },
      { id: 'reports', label: 'Approval History', icon: BarChart3, badge: dashboard?.history.length ?? 0 },
      {
        id: 'security',
        label: 'Security & Recovery',
        icon: ShieldAlert,
        badge: dashboard?.recoveryIncidents?.length ?? 0,
      },
      { id: 'profile', label: 'Profile', icon: User },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
    [dashboard]
  );

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Independent Trustee Portal"
      userLabel={dashboard ? `Trustee Slot #${dashboard.trustee.slotNumber}` : undefined}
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
          <h1 className="text-lg font-semibold">Trustee Authentication</h1>
          <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
            Independent 3-of-5 quorum member login (Trustees 1–5). TOTP MFA required.
          </p>
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-700 dark:text-zinc-300">Trustee ID</label>
              <input
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="trustee.1"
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
          <div className="mt-4 border-t border-zinc-100 pt-4 text-center dark:border-zinc-800">
            <button
              type="button"
              onClick={() => setStage('setup')}
              className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
            >
              First time here? Set up your password
            </button>
          </div>
        </div>
      )}

      {stage === 'setup' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <h1 className="text-lg font-semibold">Trustee First-Time Setup</h1>
          <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
            Activate your individual trustee account with your single-use setup code.
          </p>
          <form onSubmit={handleFirstTimeSetup} className="space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">Trustee ID</label>
              <input
                type="text"
                required
                value={setupForm.trusteeId}
                onChange={(e) => setSetupForm({ ...setupForm, trusteeId: e.target.value })}
                placeholder="trustee.1"
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">Setup Code</label>
              <input
                type="text"
                required
                value={setupForm.setupCode}
                onChange={(e) => setSetupForm({ ...setupForm, setupCode: e.target.value })}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 font-mono text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Create Password (min 10 chars)
              </label>
              <input
                type="password"
                required
                minLength={10}
                value={setupForm.newPassword}
                onChange={(e) => setSetupForm({ ...setupForm, newPassword: e.target.value })}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Confirm Password
              </label>
              <input
                type="password"
                required
                minLength={10}
                value={setupForm.confirmPassword}
                onChange={(e) => setSetupForm({ ...setupForm, confirmPassword: e.target.value })}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {busy ? 'Activating...' : 'Activate Trustee Account'}
            </button>
          </form>
          <div className="mt-4 border-t border-zinc-100 pt-4 text-center dark:border-zinc-800">
            <button type="button" onClick={() => setStage('login')} className="text-xs text-zinc-500 hover:underline">
              Back to Sign In
            </button>
          </div>
        </div>
      )}

      {stage === 'mfa' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-3 flex items-center gap-2">
            <LockKeyhole className="h-5 w-5 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold">Authenticator MFA Verification</h2>
          </div>
          <p className="mb-4 text-xs text-zinc-500 dark:text-zinc-400">
            Enter your 6-digit TOTP authenticator code to unlock trustee voting.
          </p>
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
              className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {busy ? 'Verifying...' : 'Verify MFA'}
            </button>
          </form>
        </div>
      )}

      {stage === 'dashboard' && dashboard && (
        <>
          {nav === 'profile' && <ProfilePanel />}
          {nav === 'settings' && <AccountSettingsPanel />}

          {nav === 'dashboard' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
                    <Shield className="h-5 w-5" />
                  </div>
                  <div>
                    <h1 className="text-lg font-semibold">Trustee Slot #{dashboard.trustee.slotNumber}</h1>
                    <p className="text-xs text-zinc-500 dark:text-zinc-400">
                      Cryptographic SHA-256 verification · Metadata only · Minimum 3-of-5 independent approvals required
                    </p>
                  </div>
                </div>
                <StatusBadge tone="success">Active Quorum Member</StatusBadge>
              </div>

              <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">Release Requests</div>
                  <div className="mt-1 text-2xl font-semibold">{dashboard.requests.length}</div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">Awaiting My Vote</div>
                  <div className="mt-1 text-2xl font-semibold text-blue-600 dark:text-blue-400">
                    {dashboard.requests.filter((r) => r.status === 'pending' && !r.myDecision).length}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">My Recorded Votes</div>
                  <div className="mt-1 text-2xl font-semibold">{dashboard.history.length}</div>
                </div>
              </div>
            </div>
          )}

          {(nav === 'dashboard' || nav === 'trustees') && (
            <div className={nav === 'dashboard' ? 'mt-6 space-y-4' : 'space-y-4'}>
              <div>
                <h2 className="text-base font-semibold">Paper Release Requests (3-of-5 Quorum)</h2>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Votes are immutable, bound to the exact SHA-256 digest, and enforced transactionally on the backend.
                </p>
              </div>
              {dashboard.requests.map((req) => (
                <div
                  key={req.id}
                  className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
                >
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-zinc-500">{req.examCode}</span>
                        <StatusBadge
                          tone={
                            req.status === 'authorized' ? 'success' : req.status === 'pending' ? 'warning' : 'danger'
                          }
                        >
                          {req.status.toUpperCase()} ({req.approveCount}/{req.requiredApprovals})
                        </StatusBadge>
                        {req.myDecision && <StatusBadge tone="info">Voted: {req.myDecision}</StatusBadge>}
                      </div>
                      <h3 className="text-base font-semibold">{req.examTitle}</h3>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400">
                        Session: {req.sessionIdentifier} · Paper v{req.versionNumber} · Expires:{' '}
                        {new Date(req.expiresAt).toLocaleString()}
                      </p>
                      <div className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-100 px-2.5 py-1 font-mono text-[11px] text-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                        <FileCheck2 className="h-3.5 w-3.5 text-emerald-600" />
                        SHA-256: {req.paperSha256}
                      </div>
                    </div>

                    {req.status === 'pending' && !req.myDecision && (
                      <div className="flex w-full flex-col gap-2 sm:w-64">
                        <input
                          type="text"
                          value={comments[req.id] ?? ''}
                          onChange={(e) => setComments({ ...comments, [req.id]: e.target.value })}
                          placeholder="Optional rationale..."
                          className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                        />
                        <div className="flex gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleVote(req.id, 'approve')}
                            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-blue-600 px-3 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                          >
                            <Check className="h-3.5 w-3.5" />
                            Approve
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleVote(req.id, 'reject')}
                            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-100 disabled:opacity-50 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
                          >
                            <X className="h-3.5 w-3.5" />
                            Reject
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {nav === 'reports' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Immutable Approval History</h1>
                <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                  Cryptographically bound votes cast by Trustee Slot #{dashboard.trustee.slotNumber}.
                </p>
              </div>
              <div className="overflow-x-auto rounded-2xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-[#17191e]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="px-5 py-3">Exam</th>
                      <th className="px-5 py-3">Decision</th>
                      <th className="px-5 py-3">Paper SHA-256</th>
                      <th className="px-5 py-3">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                    {dashboard.history.map((h) => (
                      <tr key={h.id}>
                        <td className="px-5 py-3">
                          <div className="font-medium">{h.exam_title}</div>
                          <div className="font-mono text-xs text-zinc-500">{h.exam_code}</div>
                        </td>
                        <td className="px-5 py-3">
                          <StatusBadge tone={h.decision === 'approve' ? 'success' : 'danger'}>
                            {h.decision}
                          </StatusBadge>
                        </td>
                        <td className="px-5 py-3 font-mono text-xs text-zinc-500">
                          {h.paper_sha256.slice(0, 18)}...
                        </td>
                        <td className="px-5 py-3 text-xs text-zinc-500">{new Date(h.voted_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {nav === 'security' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Security Incidents & Lockdown Recovery</h1>
                <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                  Unlocking a locked paper requires 3-of-5 independent trustee recovery votes after documented review.
                </p>
              </div>
              {!dashboard.recoveryIncidents || dashboard.recoveryIncidents.length === 0 ? (
                <div className="rounded-2xl border border-zinc-200 bg-white p-8 text-center text-sm text-zinc-500 dark:border-zinc-800 dark:bg-[#17191e]">
                  No high-severity incidents or recovery votes pending.
                </div>
              ) : (
                dashboard.recoveryIncidents.map((inc) => (
                  <div
                    key={inc.incident_id}
                    className="rounded-2xl border border-red-200 bg-white p-6 dark:border-red-900/60 dark:bg-[#17191e]"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-bold">{inc.incident_id}</span>
                          <StatusBadge tone="danger">{inc.severity}</StatusBadge>
                          <StatusBadge tone="neutral">{inc.investigation_status}</StatusBadge>
                          {inc.lifecycle_state && <StatusBadge tone="warning">{inc.lifecycle_state}</StatusBadge>}
                        </div>
                        <p className="text-sm">{inc.reason}</p>
                        {inc.investigation_outcome && (
                          <p className="text-xs text-zinc-500">
                            Investigation Outcome: {inc.investigation_outcome}
                          </p>
                        )}
                        <p className="text-xs text-zinc-500">
                          Reauthorize: {inc.reauth_votes}/3 · Replace Compromised: {inc.replace_votes}/3
                        </p>
                      </div>
                      {inc.investigation_status === 'recovery_pending' && !inc.my_recovery_decision && (
                        <div className="flex gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleRecoveryVote(inc.incident_id, 'reauthorize')}
                            className="rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700"
                          >
                            Vote Reauthorize
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleRecoveryVote(inc.incident_id, 'replace_compromised')}
                            className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2 text-xs font-medium text-red-700 hover:bg-red-100 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
                          >
                            Mark Compromised
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </>
      )}
    </PortalShell>
  );
}
