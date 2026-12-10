import React, { useEffect, useState } from 'react';
import { AlertTriangle, Building2, EyeOff, UserCheck } from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge } from '../components/PortalShell.tsx';

interface ConductorDashboard {
  centre: { id: string; code: string; name: string; location: string };
  exams: Array<{
    examId: string;
    examCode: string;
    title: string;
    subjectName: string;
    scheduledStart: string;
    scheduledEnd: string;
    durationMinutes: number;
    examStatus: string;
    releaseStatus: string;
    paperLifecycleState?: string;
    lockdownActive?: boolean;
    approvalsCount: number;
    requiredApprovals: number;
  }>;
  students: Array<{
    assignment_id: string;
    exam_id: string;
    student_user_id: string;
    attendance_status: string;
    verified_at: string | null;
    full_name: string;
    registration_number: string;
    exam_code: string;
    submitted: number;
  }>;
  reports: Array<{
    id: string;
    exam_code: string;
    student_registration_number: string | null;
    severity: string;
    description: string;
    created_at: string;
  }>;
}

export function ConductorPortal({ onBack }: { onBack: () => void }) {
  const [dashboard, setDashboard] = useState<ConductorDashboard | null>(null);
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [setupMode, setSetupMode] = useState(false);
  const [setupForm, setSetupForm] = useState({
    conductorId: '',
    setupCode: '',
    newPassword: '',
    confirmPassword: '',
  });

  const [reportForm, setReportForm] = useState({
    examId: '',
    studentUserId: '',
    severity: 'medium' as 'low' | 'medium' | 'high' | 'critical',
    description: '',
  });

  async function loadDashboard() {
    const data = await apiRequest<ConductorDashboard>('/api/conductor/dashboard');
    setDashboard(data);
    setReportForm((prev) => ({
      ...prev,
      examId: prev.examId || data.exams[0]?.examId || '',
    }));
  }

  useEffect(() => {
    apiRequest<{ role: string }>('/api/auth/me')
      .then((me) => {
        if (me.role === 'conductor') loadDashboard();
      })
      .catch(() => {});
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await apiRequest('/api/auth/conductor/login', {
        method: 'POST',
        body: { identifier, password },
      });
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Login failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleMarkAttendance(assignmentId: string, status: 'present' | 'absent' | 'flagged') {
    setError(null);
    setInfo(null);
    try {
      await apiRequest('/api/conductor/attendance', {
        method: 'POST',
        body: { assignmentId, status },
      });
      setInfo(`Attendance updated to '${status}'.`);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Attendance update failed.');
    }
  }

  async function handleReportSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      await apiRequest('/api/conductor/reports', {
        method: 'POST',
        body: {
          examId: reportForm.examId,
          studentUserId: reportForm.studentUserId || undefined,
          severity: reportForm.severity,
          description: reportForm.description,
        },
      });
      setReportForm((prev) => ({ ...prev, description: '', studentUserId: '' }));
      setInfo('Suspicious activity incident recorded in audit trail.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to submit report.');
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
      await apiRequest('/api/auth/conductor/setup-password', {
        method: 'POST',
        body: setupForm,
      });
      setIdentifier(setupForm.conductorId.trim());
      setPassword('');
      setSetupForm({ conductorId: '', setupCode: '', newPassword: '', confirmPassword: '' });
      setSetupMode(false);
      setInfo('Password created successfully. Please sign in with your Conductor ID and new password.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'First-time password setup failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    setCsrfToken(null);
    setDashboard(null);
  }

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Conductor / Invigilator Portal"
      userLabel={dashboard ? `Centre ${dashboard.centre.code} — ${dashboard.centre.name}` : undefined}
      onBack={!dashboard ? onBack : undefined}
      onLogout={dashboard ? handleLogout : undefined}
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

      {!dashboard ? (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          {!setupMode ? (
            <>
              <h1 className="mb-1 text-lg font-semibold">Centre Invigilator Sign In</h1>
              <p className="mb-5 text-xs text-stone-500">
                Access is isolated strictly to your server-assigned examination centre.
              </p>
              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-stone-700">Conductor ID</label>
                  <input
                    type="text"
                    required
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="conductor.101"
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
                  {busy ? 'Signing in...' : 'Sign In'}
                </button>
              </form>
              <div className="mt-4 border-t border-stone-100 pt-4 text-center">
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setInfo(null);
                    setSetupMode(true);
                  }}
                  className="text-xs font-medium text-stone-700 underline underline-offset-4 hover:text-stone-900"
                >
                  First time here? Set up your password
                </button>
              </div>
            </>
          ) : (
            <>
              <h1 className="mb-1 text-lg font-semibold">Conductor First-Time Password Setup</h1>
              <p className="mb-5 text-xs text-stone-500">
                Enter your pre-registered Conductor ID and the one-time setup code issued by your institution.
              </p>
              <form onSubmit={handleFirstTimeSetup} className="space-y-3.5">
                <div>
                  <label className="mb-1 block text-xs font-medium text-stone-700">Registered Conductor ID</label>
                  <input
                    type="text"
                    required
                    value={setupForm.conductorId}
                    onChange={(e) => setSetupForm({ ...setupForm, conductorId: e.target.value })}
                    placeholder="conductor.101"
                    className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-stone-700">Institution Setup Code</label>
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
                  {busy ? 'Setting up password...' : 'Set Password & Continue'}
                </button>
              </form>
              <div className="mt-4 border-t border-stone-100 pt-4 text-center">
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setSetupMode(false);
                  }}
                  className="text-xs font-medium text-stone-600 hover:text-stone-900"
                >
                  Back to Conductor Sign In
                </button>
              </div>
            </>
          )}
        </div>
      ) : (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-stone-200 bg-white p-5">
            <div className="flex items-center gap-3">
              <Building2 className="h-5 w-5 text-stone-700" />
              <div>
                <h1 className="text-base font-semibold">
                  Centre {dashboard.centre.code}: {dashboard.centre.name}
                </h1>
                <p className="text-xs text-stone-500">{dashboard.centre.location}</p>
              </div>
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-stone-200 bg-stone-50 px-3 py-1.5 text-xs text-stone-700">
              <EyeOff className="h-3.5 w-3.5 text-stone-500" />
              Metadata-Only Mode: Question paper content & keys are restricted
            </div>
          </div>

          <section className="space-y-3">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-stone-500">
              Assigned Examinations (Metadata & Release Status)
            </h2>
            <div className="grid gap-4 md:grid-cols-2">
              {dashboard.exams.map((ex) => (
                <div key={ex.examId} className="rounded-2xl border border-stone-200 bg-white p-5">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-stone-500">{ex.examCode}</span>
                    <StatusBadge
                      tone={
                        ex.lockdownActive
                          ? 'danger'
                          : ex.releaseStatus === 'authorized'
                            ? 'success'
                            : 'warning'
                      }
                    >
                      {ex.lockdownActive
                        ? `LOCKDOWN (${ex.paperLifecycleState})`
                        : ex.releaseStatus === 'authorized'
                          ? 'Release Authorized'
                          : `Quorum ${ex.approvalsCount}/${ex.requiredApprovals}`}
                    </StatusBadge>
                  </div>
                  <h3 className="font-semibold text-stone-900">{ex.title}</h3>
                  <p className="mt-1 text-xs text-stone-600">Subject: {ex.subjectName}</p>
                  <p className="mt-1 text-xs text-stone-500">
                    Window: {new Date(ex.scheduledStart).toLocaleString()} — {new Date(ex.scheduledEnd).toLocaleString()}
                  </p>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-2xl border border-stone-200 bg-white p-6">
            <div className="mb-4 flex items-center gap-2">
              <UserCheck className="h-4 w-4 text-stone-700" />
              <h2 className="text-base font-semibold">Centre Attendance & Identity Verification</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-stone-200 text-xs text-stone-500">
                    <th className="pb-2.5 font-medium">Reg. No.</th>
                    <th className="pb-2.5 font-medium">Candidate</th>
                    <th className="pb-2.5 font-medium">Exam</th>
                    <th className="pb-2.5 font-medium">Status</th>
                    <th className="pb-2.5 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-100">
                  {dashboard.students.map((st) => (
                    <tr key={st.assignment_id}>
                      <td className="py-3 font-mono text-xs">{st.registration_number}</td>
                      <td className="py-3 font-medium">{st.full_name}</td>
                      <td className="py-3 text-xs text-stone-600">{st.exam_code}</td>
                      <td className="py-3">
                        <StatusBadge
                          tone={
                            st.attendance_status === 'present'
                              ? 'success'
                              : st.attendance_status === 'flagged'
                                ? 'danger'
                                : 'neutral'
                          }
                        >
                          {st.attendance_status}
                        </StatusBadge>
                      </td>
                      <td className="py-3 text-right">
                        <div className="inline-flex gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleMarkAttendance(st.assignment_id, 'present')}
                            className="rounded-md border border-stone-200 px-2.5 py-1 text-xs hover:bg-stone-100"
                          >
                            Verify Present
                          </button>
                          <button
                            type="button"
                            onClick={() => handleMarkAttendance(st.assignment_id, 'absent')}
                            className="rounded-md border border-stone-200 px-2.5 py-1 text-xs hover:bg-stone-100"
                          >
                            Absent
                          </button>
                          <button
                            type="button"
                            onClick={() => handleMarkAttendance(st.assignment_id, 'flagged')}
                            className="rounded-md border border-red-200 px-2.5 py-1 text-xs text-red-700 hover:bg-red-50"
                          >
                            Flag
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="grid gap-6 md:grid-cols-2">
            <form onSubmit={handleReportSubmit} className="rounded-2xl border border-stone-200 bg-white p-6 space-y-3.5">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-700" />
                <h2 className="text-base font-semibold">Report Suspicious Activity</h2>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Examination</label>
                <select
                  value={reportForm.examId}
                  onChange={(e) => setReportForm({ ...reportForm, examId: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                >
                  {dashboard.exams.map((ex) => (
                    <option key={ex.examId} value={ex.examId}>
                      {ex.examCode} — {ex.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Candidate (Optional)</label>
                <select
                  value={reportForm.studentUserId}
                  onChange={(e) => setReportForm({ ...reportForm, studentUserId: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                >
                  <option value="">General centre incident</option>
                  {dashboard.students.map((st) => (
                    <option key={st.student_user_id} value={st.student_user_id}>
                      {st.registration_number} — {st.full_name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Severity</label>
                <select
                  value={reportForm.severity}
                  onChange={(e) =>
                    setReportForm({
                      ...reportForm,
                      severity: e.target.value as 'low' | 'medium' | 'high' | 'critical',
                    })
                  }
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Observation Details</label>
                <textarea
                  required
                  minLength={5}
                  rows={3}
                  value={reportForm.description}
                  onChange={(e) => setReportForm({ ...reportForm, description: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 p-2.5 text-sm"
                />
              </div>
              <button
                type="submit"
                className="rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800"
              >
                Submit Incident Report
              </button>
            </form>

            <div className="rounded-2xl border border-stone-200 bg-white p-6">
              <h2 className="mb-3 text-base font-semibold">Recent Centre Incident Log</h2>
              {dashboard.reports.length === 0 ? (
                <p className="text-sm text-stone-500">No incidents reported at this centre.</p>
              ) : (
                <div className="space-y-3">
                  {dashboard.reports.map((r) => (
                    <div key={r.id} className="rounded-xl border border-stone-200 p-3 text-xs">
                      <div className="mb-1 flex items-center justify-between">
                        <span className="font-mono font-semibold">{r.exam_code}</span>
                        <StatusBadge tone={r.severity === 'critical' || r.severity === 'high' ? 'danger' : 'warning'}>
                          {r.severity}
                        </StatusBadge>
                      </div>
                      <p className="text-stone-700">{r.description}</p>
                      <p className="mt-1 text-stone-400">{new Date(r.created_at).toLocaleString()}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </PortalShell>
  );
}
