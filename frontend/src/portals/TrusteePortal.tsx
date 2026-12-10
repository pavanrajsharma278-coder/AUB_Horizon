import React, { useEffect, useState } from 'react';
import { Check, FileCheck2, Shield, X } from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge } from '../components/PortalShell.tsx';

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
      if (res.stage === 'mfa_required') {
        setStage('mfa');
      } else {
        await loadDashboard();
      }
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
        `Immutable vote '${decision}' recorded. Quorum progress: ${res.approveCount}/${res.requiredApprovals} (${res.status}).`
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
      setInfo('Trustee password activated. Please sign in with your Trustee ID and new password.');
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

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Independent Trustee Portal (3-of-5 Quorum)"
      userLabel={dashboard ? `Trustee Slot #${dashboard.trustee.slotNumber}` : undefined}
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
          <h1 className="mb-1 text-lg font-semibold">Trustee Authentication</h1>
          <p className="mb-5 text-xs text-stone-500">
            Independent quorum member login (Trustees 1–5). MFA required.
          </p>
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-stone-700">Trustee ID</label>
              <input
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="trustee.1"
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
          <div className="mt-4 border-t border-stone-100 pt-4 text-center">
            <button
              type="button"
              onClick={() => {
                setError(null);
                setInfo(null);
                setStage('setup');
              }}
              className="text-xs font-medium text-stone-700 underline underline-offset-4 hover:text-stone-900"
            >
              First time here? Set up your password
            </button>
          </div>
        </div>
      )}

      {stage === 'setup' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <h1 className="mb-1 text-lg font-semibold">Trustee First-Time Password Setup</h1>
          <p className="mb-5 text-xs text-stone-500">
            Activate your individual trustee account using your registered Trustee ID and unique setup code.
          </p>
          <form onSubmit={handleFirstTimeSetup} className="space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Registered Trustee ID</label>
              <input
                type="text"
                required
                value={setupForm.trusteeId}
                onChange={(e) => setSetupForm({ ...setupForm, trusteeId: e.target.value })}
                placeholder="trustee.1"
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Unique Setup Code</label>
              <input
                type="text"
                required
                value={setupForm.setupCode}
                onChange={(e) => setSetupForm({ ...setupForm, setupCode: e.target.value })}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 font-mono text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">New Password (min 10 chars)</label>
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
              <label className="mb-1 block text-xs font-medium text-stone-700">Confirm New Password</label>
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
              {busy ? 'Activating account...' : 'Set Password & Continue'}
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
              Back to Trustee Sign In
            </button>
          </div>
        </div>
      )}

      {stage === 'mfa' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <div className="mb-3 flex items-center gap-2">
            <Shield className="h-5 w-5 text-stone-700" />
            <h2 className="text-base font-semibold">Authenticator TOTP Verification</h2>
          </div>
          <p className="mb-4 text-xs text-stone-600">
            Enter the 6-digit TOTP code from your authenticator app to unlock voting.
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
              placeholder="6-digit TOTP"
              className="w-full rounded-lg border border-stone-300 px-3 py-2.5 text-center font-mono text-lg tracking-widest outline-none focus:border-stone-900"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
            >
              Verify & Open Quorum Console
            </button>
          </form>
        </div>
      )}

      {stage === 'dashboard' && dashboard && (
        <div className="space-y-6">
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-stone-500">
                Examination Paper Release Requests
              </h2>
              <span className="text-xs text-stone-500">
                Blind-Approval Mode: Plaintext paper is never exposed to trustees
              </span>
            </div>

            {dashboard.requests.map((r) => (
              <div key={r.id} className="rounded-2xl border border-stone-200 bg-white p-6">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-stone-500">{r.examCode}</span>
                      <StatusBadge
                        tone={
                          r.status === 'authorized'
                            ? 'success'
                            : r.status === 'pending'
                              ? 'warning'
                              : 'danger'
                        }
                      >
                        {r.status.toUpperCase()}
                      </StatusBadge>
                      <StatusBadge tone="neutral">Paper v{r.versionNumber}</StatusBadge>
                    </div>
                    <h3 className="text-lg font-semibold">{r.examTitle}</h3>
                    <p className="text-xs text-stone-600">
                      Subject: {r.subjectName} · Session: {r.sessionIdentifier}
                    </p>
                    <div className="mt-2 flex items-center gap-2 rounded-lg border border-stone-200 bg-stone-50 px-3 py-2 text-xs">
                      <FileCheck2 className="h-4 w-4 text-emerald-700" />
                      <span className="text-stone-600">SHA-256 Integrity Digest:</span>
                      <span className="font-mono text-stone-900">{r.paperSha256}</span>
                    </div>
                  </div>

                  <div className="min-w-52 rounded-xl border border-stone-200 bg-stone-50 p-4 text-sm">
                    <div className="text-xs text-stone-500">3-of-5 Quorum Tally</div>
                    <div className="mt-1 text-2xl font-semibold">
                      {r.approveCount} / {r.requiredApprovals}
                    </div>
                    <div className="mt-1 text-xs text-stone-600">
                      {r.remainingApprovals > 0
                        ? `${r.remainingApprovals} more approval(s) required`
                        : 'Threshold reached'}
                      {r.rejectCount > 0 ? ` · ${r.rejectCount} rejection(s)` : ''}
                    </div>
                  </div>
                </div>

                <div className="mt-5 border-t border-stone-100 pt-4">
                  {r.myDecision ? (
                    <div className="text-xs text-stone-600">
                      Your immutable decision:{' '}
                      <strong className="uppercase text-stone-900">{r.myDecision}</strong> recorded at{' '}
                      {r.myVotedAt ? new Date(r.myVotedAt).toLocaleString() : ''}
                    </div>
                  ) : r.status === 'pending' ? (
                    <div className="flex flex-wrap items-center gap-3">
                      <input
                        type="text"
                        placeholder="Optional audit note..."
                        value={comments[r.id] ?? ''}
                        onChange={(e) => setComments({ ...comments, [r.id]: e.target.value })}
                        className="flex-1 rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                      />
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleVote(r.id, 'approve')}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
                      >
                        <Check className="h-4 w-4" />
                        Approve Release
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleVote(r.id, 'reject')}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-white px-4 py-2 text-sm font-medium text-red-700 hover:bg-red-50 disabled:opacity-50"
                      >
                        <X className="h-4 w-4" />
                        Reject
                      </button>
                    </div>
                  ) : (
                    <div className="text-xs text-stone-500">Voting closed ({r.status}).</div>
                  )}
                </div>
              </div>
            ))}
          </section>

          {dashboard.recoveryIncidents && dashboard.recoveryIncidents.length > 0 && (
            <section className="space-y-3">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-red-700">
                Emergency Security Alerts &amp; 3-of-5 Recovery Authorization
              </h2>
              {dashboard.recoveryIncidents.map((inc) => (
                <div key={inc.incident_id} className="rounded-2xl border border-red-200 bg-white p-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold">{inc.incident_id}</span>
                      <StatusBadge tone={inc.severity === 'CRITICAL' ? 'danger' : 'warning'}>
                        {inc.severity}
                      </StatusBadge>
                      {inc.lifecycle_state && <StatusBadge tone="neutral">{inc.lifecycle_state}</StatusBadge>}
                    </div>
                    <span className="text-xs text-stone-500">{new Date(inc.created_at).toLocaleString()}</span>
                  </div>
                  <p className="mt-2 text-sm text-stone-800">{inc.reason}</p>
                  {inc.investigation_outcome && (
                    <p className="mt-1 text-xs text-stone-600">
                      <strong>Investigation Outcome:</strong> {inc.investigation_outcome}
                    </p>
                  )}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-stone-100 pt-3 text-xs">
                    <span>
                      Recovery Votes — Reauthorize: <strong>{inc.reauth_votes}/3</strong> · Replace Compromised:{' '}
                      <strong>{inc.replace_votes}/3</strong>
                    </span>
                    {inc.investigation_status === 'recovery_pending' && !inc.my_recovery_decision ? (
                      <div className="flex gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleRecoveryVote(inc.incident_id, 'reauthorize')}
                          className="rounded-lg bg-stone-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-stone-800"
                        >
                          Approve Reauthorization
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleRecoveryVote(inc.incident_id, 'replace_compromised')}
                          className="rounded-lg border border-red-200 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50"
                        >
                          Mark Compromised (Replace)
                        </button>
                      </div>
                    ) : inc.my_recovery_decision ? (
                      <span className="text-stone-600">Your recovery vote: {inc.my_recovery_decision}</span>
                    ) : (
                      <span className="text-stone-500">Investigation status: {inc.investigation_status}</span>
                    )}
                  </div>
                </div>
              ))}
            </section>
          )}

          <section className="rounded-2xl border border-stone-200 bg-white p-6">
            <h2 className="mb-3 text-base font-semibold">My Immutable Approval History</h2>
            {dashboard.history.length === 0 ? (
              <p className="text-sm text-stone-500">No decisions recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-stone-200 text-stone-500">
                      <th className="pb-2">Exam</th>
                      <th className="pb-2">Decision</th>
                      <th className="pb-2">Bound Paper Hash</th>
                      <th className="pb-2">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-stone-100">
                    {dashboard.history.map((h) => (
                      <tr key={h.id}>
                        <td className="py-2.5 font-medium">{h.exam_code} — {h.exam_title}</td>
                        <td className="py-2.5">
                          <StatusBadge tone={h.decision === 'approve' ? 'success' : 'danger'}>
                            {h.decision}
                          </StatusBadge>
                        </td>
                        <td className="py-2.5 font-mono text-stone-600">{h.paper_sha256.slice(0, 20)}...</td>
                        <td className="py-2.5 text-stone-500">{new Date(h.voted_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </PortalShell>
  );
}
