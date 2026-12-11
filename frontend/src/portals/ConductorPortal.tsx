import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  Building2,
  EyeOff,
  GraduationCap,
  LayoutDashboard,
  Search,
  Settings,
  ShieldAlert,
  User,
  UserCheck,
} from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge, type NavItem } from '../components/PortalShell.tsx';
import { AccountSettingsPanel, ProfilePanel } from '../components/AccountPanels.tsx';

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
  securityAlerts?: Array<{
    event_id: string;
    timestamp: string;
    actor_role: string | null;
    action: string;
    result: string;
  }>;
  readinessSummary?: {
    totalStudents: number;
    presentCount: number;
    absentCount: number;
    flaggedCount: number;
    pendingCount: number;
    submittedCount: number;
    anyLockdown: boolean;
    allExamsReleased: boolean;
  };
}

export function ConductorPortal({ onBack }: { onBack: () => void }) {
  const [dashboard, setDashboard] = useState<ConductorDashboard | null>(null);
  const [nav, setNav] = useState<
    'dashboard' | 'exams' | 'centres' | 'reports' | 'security' | 'profile' | 'settings'
  >('dashboard');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [search, setSearch] = useState('');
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
      setInfo('Password activated. Sign in with your Conductor ID and new password.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'First-time password setup failed.');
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
      setInfo('Incident report recorded in tamper-evident audit log.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to submit report.');
    }
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    setCsrfToken(null);
    setDashboard(null);
  }

  const navItems: NavItem[] = useMemo(
    () => [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'exams', label: 'Examinations', icon: GraduationCap, badge: dashboard?.exams.length ?? 0 },
      { id: 'centres', label: 'Examination Centres', icon: Building2 },
      { id: 'reports', label: 'Reports', icon: BarChart3, badge: dashboard?.reports.length ?? 0 },
      { id: 'security', label: 'Security Monitoring', icon: ShieldAlert },
      { id: 'profile', label: 'Profile', icon: User },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
    [dashboard]
  );

  const filteredStudents = useMemo(() => {
    if (!dashboard) return [];
    const term = search.trim().toLowerCase();
    if (!term) return dashboard.students;
    return dashboard.students.filter(
      (s) =>
        s.full_name.toLowerCase().includes(term) ||
        s.registration_number.toLowerCase().includes(term) ||
        s.exam_code.toLowerCase().includes(term)
    );
  }, [dashboard, search]);

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Conductor Portal"
      userLabel={dashboard ? `Centre ${dashboard.centre.code}` : undefined}
      navItems={navItems}
      activeNav={nav}
      onSelectNav={(id) => setNav(id as typeof nav)}
      authenticated={Boolean(dashboard)}
      onBack={!dashboard ? onBack : undefined}
      onLogout={dashboard ? handleLogout : undefined}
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

      {!dashboard ? (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          {!setupMode ? (
            <>
              <h1 className="text-lg font-semibold">Conductor Sign In</h1>
              <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
                Centre-isolated operations only. Question papers and answer keys are never accessible.
              </p>
              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                    Conductor ID
                  </label>
                  <input
                    type="text"
                    required
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="conductor.101"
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
                  {busy ? 'Signing in...' : 'Sign In'}
                </button>
              </form>
              <div className="mt-4 border-t border-zinc-100 pt-4 text-center dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setInfo(null);
                    setSetupMode(true);
                  }}
                  className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
                >
                  First time here? Set up your password
                </button>
              </div>
            </>
          ) : (
            <>
              <h1 className="text-lg font-semibold">Conductor First-Time Setup</h1>
              <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
                Verify your registered Conductor ID and single-use setup code.
              </p>
              <form onSubmit={handleFirstTimeSetup} className="space-y-3.5">
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                    Registered Conductor ID
                  </label>
                  <input
                    type="text"
                    required
                    value={setupForm.conductorId}
                    onChange={(e) => setSetupForm({ ...setupForm, conductorId: e.target.value })}
                    placeholder="conductor.103"
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                    Single-Use Setup Code
                  </label>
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
                  {busy ? 'Activating...' : 'Activate Conductor Account'}
                </button>
              </form>
              <div className="mt-4 border-t border-zinc-100 pt-4 text-center dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => setSetupMode(false)}
                  className="text-xs font-medium text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200"
                >
                  Back to Sign In
                </button>
              </div>
            </>
          )}
        </div>
      ) : (
        <>
          {nav === 'profile' && <ProfilePanel />}
          {nav === 'settings' && <AccountSettingsPanel />}

          {nav === 'dashboard' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-xl font-semibold tracking-tight">
                    Centre {dashboard.centre.code} — {dashboard.centre.name}
                  </h1>
                  <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">{dashboard.centre.location}</p>
                </div>
                <StatusBadge tone="neutral">
                  <EyeOff className="mr-1.5 h-3.5 w-3.5" />
                  Zero Paper Access Enforced
                </StatusBadge>
              </div>

              <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500 dark:text-zinc-400">Assigned Students</div>
                  <div className="mt-1 text-2xl font-semibold">
                    {dashboard.readinessSummary?.totalStudents ?? dashboard.students.length}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500 dark:text-zinc-400">Marked Present</div>
                  <div className="mt-1 text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                    {dashboard.readinessSummary?.presentCount ?? 0}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500 dark:text-zinc-400">Submissions</div>
                  <div className="mt-1 text-2xl font-semibold text-blue-600 dark:text-blue-400">
                    {dashboard.readinessSummary?.submittedCount ?? 0}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500 dark:text-zinc-400">Centre Readiness</div>
                  <div className="mt-2">
                    <StatusBadge
                      tone={
                        dashboard.readinessSummary?.anyLockdown
                          ? 'danger'
                          : dashboard.readinessSummary?.allExamsReleased
                            ? 'success'
                            : 'warning'
                      }
                    >
                      {dashboard.readinessSummary?.anyLockdown
                        ? 'LOCKDOWN HOLD'
                        : dashboard.readinessSummary?.allExamsReleased
                          ? 'READY'
                          : 'AWAITING RELEASE'}
                    </StatusBadge>
                  </div>
                </div>
              </div>
            </div>
          )}

          {(nav === 'dashboard' || nav === 'exams') && (
            <div className={nav === 'dashboard' ? 'mt-6 space-y-4' : 'space-y-4'}>
              <div>
                <h2 className="text-base font-semibold">Assigned Examinations (Metadata Only)</h2>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Release status and schedule tracking for your centre.
                </p>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                {dashboard.exams.map((ex) => (
                  <div
                    key={ex.examId}
                    className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-zinc-500">{ex.examCode}</span>
                      <StatusBadge
                        tone={ex.lockdownActive ? 'danger' : ex.releaseStatus === 'authorized' ? 'success' : 'warning'}
                      >
                        {ex.lockdownActive
                          ? `LOCKDOWN (${ex.paperLifecycleState})`
                          : ex.releaseStatus === 'authorized'
                            ? 'Authorized (3/5)'
                            : `${ex.releaseStatus} (${ex.approvalsCount}/${ex.requiredApprovals})`}
                      </StatusBadge>
                    </div>
                    <h3 className="mt-2 text-sm font-semibold">{ex.title}</h3>
                    <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">
                      {ex.subjectName} · {ex.durationMinutes} mins
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {nav === 'centres' && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-xl font-semibold tracking-tight">Student Attendance & Eligibility</h1>
                  <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                    Isolated strictly to Centre {dashboard.centre.code}.
                  </p>
                </div>
                <div className="relative w-full sm:w-64">
                  <Search className="absolute top-2.5 left-3 h-4 w-4 text-zinc-400" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search student or reg no..."
                    className="w-full rounded-xl border border-zinc-200 bg-white py-2 pr-3 pl-9 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-[#17191e]"
                  />
                </div>
              </div>

              <div className="overflow-x-auto rounded-2xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-[#17191e]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="px-5 py-3">Reg. No.</th>
                      <th className="px-5 py-3">Student</th>
                      <th className="px-5 py-3">Exam</th>
                      <th className="px-5 py-3">Attendance</th>
                      <th className="px-5 py-3">Exam Status</th>
                      <th className="px-5 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                    {filteredStudents.map((st) => (
                      <tr key={st.assignment_id}>
                        <td className="px-5 py-3 font-mono text-xs">{st.registration_number}</td>
                        <td className="px-5 py-3 font-medium">{st.full_name}</td>
                        <td className="px-5 py-3 font-mono text-xs">{st.exam_code}</td>
                        <td className="px-5 py-3">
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
                        <td className="px-5 py-3">
                          <StatusBadge tone={st.submitted ? 'success' : 'neutral'}>
                            {st.submitted ? 'Submitted' : 'Active / Pending'}
                          </StatusBadge>
                        </td>
                        <td className="px-5 py-3 text-right">
                          <div className="inline-flex gap-1.5">
                            {(['present', 'absent', 'flagged'] as const).map((status) => (
                              <button
                                key={status}
                                type="button"
                                onClick={() => handleMarkAttendance(st.assignment_id, status)}
                                className="rounded-lg border border-zinc-200 px-2.5 py-1 text-xs font-medium capitalize hover:bg-zinc-50 dark:border-zinc-700 dark:hover:bg-zinc-800"
                              >
                                {status}
                              </button>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {nav === 'reports' && (
            <div className="grid gap-6 lg:grid-cols-2">
              <form
                onSubmit={handleReportSubmit}
                className="space-y-4 rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
              >
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-amber-600" />
                  <h2 className="text-base font-semibold">Report Centre Incident</h2>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">Exam</label>
                    <select
                      value={reportForm.examId}
                      onChange={(e) => setReportForm({ ...reportForm, examId: e.target.value })}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    >
                      {dashboard.exams.map((ex) => (
                        <option key={ex.examId} value={ex.examId}>
                          {ex.examCode}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                      Severity
                    </label>
                    <select
                      value={reportForm.severity}
                      onChange={(e) =>
                        setReportForm({
                          ...reportForm,
                          severity: e.target.value as 'low' | 'medium' | 'high' | 'critical',
                        })
                      }
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    >
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    Student (Optional)
                  </label>
                  <select
                    value={reportForm.studentUserId}
                    onChange={(e) => setReportForm({ ...reportForm, studentUserId: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                  >
                    <option value="">General Centre Incident</option>
                    {dashboard.students.map((st) => (
                      <option key={st.student_user_id} value={st.student_user_id}>
                        {st.registration_number} — {st.full_name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    Incident Description
                  </label>
                  <textarea
                    rows={3}
                    required
                    minLength={5}
                    value={reportForm.description}
                    onChange={(e) => setReportForm({ ...reportForm, description: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 p-3 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded-xl bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
                >
                  Submit Report
                </button>
              </form>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="mb-3 flex items-center gap-2">
                  <UserCheck className="h-4 w-4 text-zinc-600 dark:text-zinc-400" />
                  <h2 className="text-base font-semibold">Centre Incident History</h2>
                </div>
                {dashboard.reports.length === 0 ? (
                  <div className="rounded-xl bg-zinc-50 p-6 text-center text-xs text-zinc-500 dark:bg-zinc-900/60">
                    No incident reports filed for Centre {dashboard.centre.code}.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {dashboard.reports.map((r) => (
                      <div
                        key={r.id}
                        className="rounded-xl border border-zinc-100 bg-zinc-50 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-900/60"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold">{r.exam_code}</span>
                          <StatusBadge
                            tone={r.severity === 'critical' || r.severity === 'high' ? 'danger' : 'warning'}
                          >
                            {r.severity}
                          </StatusBadge>
                        </div>
                        <p className="mt-1.5 text-zinc-700 dark:text-zinc-300">{r.description}</p>
                        <div className="mt-1 text-[11px] text-zinc-400">
                          {new Date(r.created_at).toLocaleString()}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {nav === 'security' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Centre Security Events</h1>
                <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                  Denied and failed access events scoped to Centre {dashboard.centre.code}.
                </p>
              </div>
              <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                {!dashboard.securityAlerts || dashboard.securityAlerts.length === 0 ? (
                  <p className="text-sm text-zinc-500">No security alerts recorded for this centre.</p>
                ) : (
                  <div className="space-y-2">
                    {dashboard.securityAlerts.map((a) => (
                      <div
                        key={a.event_id}
                        className="flex items-center justify-between rounded-xl border border-zinc-100 px-3.5 py-2.5 text-xs dark:border-zinc-800"
                      >
                        <div>
                          <span className="font-mono font-semibold">{a.action}</span>
                          <span className="ml-2 text-zinc-500">{a.actor_role ?? 'system'}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <StatusBadge tone="danger">{a.result}</StatusBadge>
                          <span className="text-zinc-400">{new Date(a.timestamp).toLocaleString()}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </PortalShell>
  );
}
