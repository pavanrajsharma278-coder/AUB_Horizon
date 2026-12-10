import React, { useEffect, useState } from 'react';
import { CheckCircle2, Clock, FileLock2, KeyRound, Smartphone } from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge } from '../components/PortalShell.tsx';

interface CatalogData {
  centres: Array<{ id: string; code: string; name: string; location: string }>;
  exams: Array<{ id: string; exam_code: string; title: string; subject_name: string }>;
}

interface StudentDashboard {
  student: {
    userId: string;
    fullName: string;
    registrationNumber: string;
    phoneVerified: boolean;
    otpVerified: boolean;
    centre: { id: string; code: string; name: string; location: string };
  };
  exams: Array<{
    examId: string;
    examCode: string;
    title: string;
    subjectName: string;
    scheduledStart: string;
    scheduledEnd: string;
    durationMinutes: number;
    examStatus: string;
    attendanceStatus: string;
    submittedAt: string | null;
    releaseAuthorized: boolean;
    releaseReason: string;
    approvalsCount: number;
    paperLifecycleState?: string;
    lockdownActive?: boolean;
    withinExamWindow: boolean;
    canStartExam: boolean;
  }>;
}

interface WatermarkedPaper {
  examId: string;
  paperVersionId: string;
  versionNumber: number;
  plaintextSha256: string;
  watermark: {
    registrationNumber: string;
    centreId: string;
    watermarkTag: string;
    issuedAt: string;
    notice: string;
  };
  paper: {
    title: string;
    subject: string;
    instructions: string[];
    questions: Array<{
      id: string;
      prompt: string;
      options?: string[];
      marks: number;
      forensicCode: string;
    }>;
  };
}

function formatCountdown(targetIso: string, nowMs: number): string {
  const diff = Date.parse(targetIso) - nowMs;
  if (diff <= 0) return '00m 00s';
  const totalSec = Math.floor(diff / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  return hrs > 0 ? `${hrs}h ${mins}m ${secs}s` : `${mins}m ${secs}s`;
}

export function StudentPortal({ onBack }: { onBack: () => void }) {
  const [authTab, setAuthTab] = useState<'login' | 'register'>('login');
  const [stage, setStage] = useState<'auth' | 'otp' | 'dashboard' | 'exam'>('auth');
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Login & OTP state
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [challengeId, setChallengeId] = useState('');
  const [maskedPhone, setMaskedPhone] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [devMockOtp, setDevMockOtp] = useState<string | null>(null);

  // Registration state
  const [catalog, setCatalog] = useState<CatalogData>({ centres: [], exams: [] });
  const [regForm, setRegForm] = useState({
    fullName: '',
    registrationNumber: '',
    phone: '',
    password: '',
    centreId: '',
    examId: '',
  });

  // Dashboard & Exam state
  const [dashboard, setDashboard] = useState<StudentDashboard | null>(null);
  const [activePaper, setActivePaper] = useState<WatermarkedPaper | null>(null);
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [nowMs, setNowMs] = useState(Date.now());

  useEffect(() => {
    const t = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    apiRequest<CatalogData>('/api/public/catalog')
      .then((c) => {
        setCatalog(c);
        setRegForm((prev) => ({
          ...prev,
          centreId: c.centres[0]?.id ?? '',
          examId: c.exams[0]?.id ?? '',
        }));
      })
      .catch(() => {});

    apiRequest<{ role: string; otpVerified: boolean; csrfToken: string }>('/api/auth/me')
      .then((me) => {
        if (me.role === 'student' && me.otpVerified) {
          loadDashboard();
        }
      })
      .catch(() => {});
  }, []);

  async function loadDashboard() {
    const data = await apiRequest<StudentDashboard>('/api/student/dashboard');
    setDashboard(data);
    setStage('dashboard');
  }

  async function handleLoginSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const res = await apiRequest<{
        challengeId: string;
        maskedPhone: string;
        delivery: { mode: string; devMockOtp?: string };
      }>('/api/auth/student/login', {
        method: 'POST',
        body: { identifier, password },
      });
      setChallengeId(res.challengeId);
      setMaskedPhone(res.maskedPhone);
      setDevMockOtp(res.delivery.mode === 'dev_mock' ? res.delivery.devMockOtp ?? null : null);
      setStage('otp');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Login failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyOtp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await apiRequest('/api/auth/student/verify-otp', {
        method: 'POST',
        body: { challengeId, otpCode },
      });
      setOtpCode('');
      setDevMockOtp(null);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'OTP verification failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleResendOtp() {
    setError(null);
    setInfo(null);
    try {
      const res = await apiRequest<{
        challengeId: string;
        delivery: { mode: string; devMockOtp?: string };
      }>('/api/auth/student/resend-otp', { method: 'POST', body: {} });
      setChallengeId(res.challengeId);
      setDevMockOtp(res.delivery.mode === 'dev_mock' ? res.delivery.devMockOtp ?? null : null);
      setInfo('A new 6-digit OTP has been dispatched.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to resend OTP.');
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      await apiRequest('/api/auth/student/register', { method: 'POST', body: regForm });
      setInfo('Registration completed. You can now sign in with your mobile number and password.');
      setAuthTab('login');
      setIdentifier(regForm.registrationNumber);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Registration failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleStartExam(examId: string) {
    setError(null);
    setBusy(true);
    try {
      const tokenRes = await apiRequest<{ accessToken: string }>(
        `/api/student/exams/${examId}/access-token`,
        { method: 'POST', body: {} }
      );
      const paper = await apiRequest<WatermarkedPaper>(`/api/student/exams/${examId}/paper`, {
        method: 'POST',
        body: { accessToken: tokenRes.accessToken },
      });
      setActivePaper(paper);
      setAnswers({});
      setStage('exam');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to open examination paper.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitExam(e: React.FormEvent) {
    e.preventDefault();
    if (!activePaper) return;
    setError(null);
    setBusy(true);
    try {
      await apiRequest(`/api/student/exams/${activePaper.examId}/submit`, {
        method: 'POST',
        body: { answers },
      });
      setActivePaper(null);
      setInfo('Examination submitted and recorded cleanly.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Submission failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    setCsrfToken(null);
    setDashboard(null);
    setActivePaper(null);
    setStage('auth');
  }

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Student Portal"
      userLabel={dashboard ? `${dashboard.student.fullName} (${dashboard.student.registrationNumber})` : undefined}
      onBack={stage === 'auth' || stage === 'otp' ? onBack : undefined}
      onLogout={stage === 'dashboard' || stage === 'exam' ? handleLogout : undefined}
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

      {stage === 'auth' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <div className="mb-6 flex border-b border-stone-200">
            <button
              type="button"
              onClick={() => setAuthTab('login')}
              className={`flex-1 pb-3 text-sm font-medium transition-colors ${
                authTab === 'login' ? 'border-b-2 border-stone-900 text-stone-900' : 'text-stone-500'
              }`}
            >
              Student Sign In
            </button>
            <button
              type="button"
              onClick={() => setAuthTab('register')}
              className={`flex-1 pb-3 text-sm font-medium transition-colors ${
                authTab === 'register' ? 'border-b-2 border-stone-900 text-stone-900' : 'text-stone-500'
              }`}
            >
              Candidate Registration
            </button>
          </div>

          {authTab === 'login' ? (
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-stone-700">
                  Mobile Number or Registration No.
                </label>
                <input
                  type="text"
                  required
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="e.g. +919900001001 or REG-101-001"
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
                className="w-full rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-stone-800 disabled:opacity-50"
              >
                {busy ? 'Verifying credentials...' : 'Continue to SMS OTP'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleRegister} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Full Name</label>
                <input
                  type="text"
                  required
                  value={regForm.fullName}
                  onChange={(e) => setRegForm({ ...regForm, fullName: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Registration Number</label>
                <input
                  type="text"
                  required
                  value={regForm.registrationNumber}
                  onChange={(e) => setRegForm({ ...regForm, registrationNumber: e.target.value })}
                  placeholder="REG-101-099"
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Mobile Number (E.164)</label>
                <input
                  type="text"
                  required
                  value={regForm.phone}
                  onChange={(e) => setRegForm({ ...regForm, phone: e.target.value })}
                  placeholder="+919876543210"
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Assigned Centre</label>
                <select
                  value={regForm.centreId}
                  onChange={(e) => setRegForm({ ...regForm, centreId: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                >
                  {catalog.centres.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.code} — {c.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Assigned Examination</label>
                <select
                  value={regForm.examId}
                  onChange={(e) => setRegForm({ ...regForm, examId: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                >
                  {catalog.exams.map((ex) => (
                    <option key={ex.id} value={ex.id}>
                      {ex.exam_code} — {ex.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Password (min 10 chars)</label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={regForm.password}
                  onChange={(e) => setRegForm({ ...regForm, password: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
              >
                {busy ? 'Creating account...' : 'Register Candidate'}
              </button>
            </form>
          )}
        </div>
      )}

      {stage === 'otp' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <div className="mb-4 flex items-center gap-2.5">
            <Smartphone className="h-5 w-5 text-stone-700" />
            <h2 className="text-base font-semibold">Mobile SMS OTP Verification</h2>
          </div>
          <p className="mb-4 text-sm text-stone-600">
            Enter the 6-digit verification code sent to <span className="font-mono font-medium">{maskedPhone}</span>.
          </p>

          {devMockOtp && (
            <div className="mb-4 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              <strong>Development Mock Mode Only:</strong> SMS gateway is in local dev mock mode (disabled in
              production). Test OTP: <span className="font-mono font-bold">{devMockOtp}</span>
            </div>
          )}

          <form onSubmit={handleVerifyOtp} className="space-y-4">
            <input
              type="text"
              inputMode="numeric"
              pattern="\d{6}"
              maxLength={6}
              required
              value={otpCode}
              onChange={(e) => setOtpCode(e.target.value)}
              placeholder="6-digit OTP"
              className="w-full rounded-lg border border-stone-300 px-3 py-2.5 text-center font-mono text-lg tracking-widest outline-none focus:border-stone-900"
            />
            <div className="flex gap-2">
              <button
                type="submit"
                disabled={busy}
                className="flex-1 rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
              >
                Verify & Enter Portal
              </button>
              <button
                type="button"
                onClick={handleResendOtp}
                className="rounded-lg border border-stone-300 px-3 py-2.5 text-sm font-medium text-stone-700 hover:bg-stone-100"
              >
                Resend
              </button>
            </div>
          </form>
        </div>
      )}

      {stage === 'dashboard' && dashboard && (
        <div className="space-y-6">
          <div className="rounded-2xl border border-stone-200 bg-white p-6">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Welcome, {dashboard.student.fullName}</h1>
                <p className="mt-1 text-sm text-stone-600">
                  Registration: <span className="font-mono font-medium text-stone-900">{dashboard.student.registrationNumber}</span>{' '}
                  · Centre {dashboard.student.centre.code} ({dashboard.student.centre.name})
                </p>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge tone={dashboard.student.otpVerified ? 'success' : 'warning'}>
                  <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                  SMS OTP Verified
                </StatusBadge>
              </div>
            </div>
          </div>

          <div className="space-y-4">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-stone-500">Assigned Examinations</h2>
            {dashboard.exams.map((ex) => (
              <div key={ex.examId} className="rounded-2xl border border-stone-200 bg-white p-6">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-stone-500">{ex.examCode}</span>
                      <StatusBadge
                        tone={ex.lockdownActive ? 'danger' : ex.releaseAuthorized ? 'success' : 'warning'}
                      >
                        {ex.lockdownActive
                          ? `EMERGENCY HOLD (${ex.paperLifecycleState})`
                          : ex.releaseAuthorized
                            ? 'Paper Released (3/5 Verified)'
                            : `Locked (${ex.approvalsCount}/3 Approvals)`}
                      </StatusBadge>
                      {ex.submittedAt && <StatusBadge tone="neutral">Submitted</StatusBadge>}
                    </div>
                    <h3 className="text-lg font-semibold">{ex.title}</h3>
                    <p className="text-sm text-stone-600">Subject: {ex.subjectName} · Duration: {ex.durationMinutes} mins</p>
                    <p className="flex items-center gap-1.5 text-xs text-stone-500">
                      <Clock className="h-3.5 w-3.5" />
                      {ex.withinExamWindow
                        ? `Session closes in ${formatCountdown(ex.scheduledEnd, nowMs)}`
                        : `Starts in ${formatCountdown(ex.scheduledStart, nowMs)}`}
                    </p>
                  </div>

                  <div className="flex flex-col items-end gap-2">
                    <button
                      type="button"
                      disabled={!ex.canStartExam || busy}
                      onClick={() => handleStartExam(ex.examId)}
                      className="inline-flex items-center gap-2 rounded-lg bg-stone-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-stone-800 disabled:cursor-not-allowed disabled:bg-stone-200 disabled:text-stone-500"
                    >
                      <KeyRound className="h-4 w-4" />
                      {ex.submittedAt ? 'Examination Completed' : 'Start Examination'}
                    </button>
                    {!ex.releaseAuthorized && (
                      <span className="text-xs text-stone-500">{ex.releaseReason}</span>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {stage === 'exam' && activePaper && (
        <form onSubmit={handleSubmitExam} className="space-y-6">
          <div className="rounded-2xl border border-stone-200 bg-white p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <FileLock2 className="h-4 w-4 text-stone-700" />
                  <h2 className="text-base font-semibold">{activePaper.paper.title}</h2>
                </div>
                <p className="mt-1 text-xs text-stone-500">
                  Paper v{activePaper.versionNumber} · Integrity SHA-256:{' '}
                  <span className="font-mono">{activePaper.plaintextSha256.slice(0, 16)}...</span>
                </p>
              </div>
              <div className="rounded-lg border border-stone-200 bg-stone-50 px-3 py-1.5 text-right font-mono text-xs text-stone-700">
                <div>WM: {activePaper.watermark.watermarkTag}</div>
                <div>REG: {activePaper.watermark.registrationNumber}</div>
              </div>
            </div>
            <ul className="mt-4 list-disc space-y-1 pl-5 text-xs text-stone-600">
              {activePaper.paper.instructions.map((inst, i) => (
                <li key={i}>{inst}</li>
              ))}
            </ul>
          </div>

          {activePaper.paper.questions.map((q, idx) => (
            <div key={q.id} className="rounded-2xl border border-stone-200 bg-white p-6">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-stone-500">
                  Question {idx + 1} · {q.marks} Marks
                </span>
                <span className="font-mono text-[11px] text-stone-400">{q.forensicCode}</span>
              </div>
              <p className="mb-4 text-sm font-medium text-stone-900">{q.prompt}</p>
              {q.options ? (
                <div className="space-y-2">
                  {q.options.map((opt) => (
                    <label
                      key={opt}
                      className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-stone-200 px-3.5 py-2.5 text-sm hover:bg-stone-50"
                    >
                      <input
                        type="radio"
                        name={q.id}
                        value={opt}
                        checked={answers[q.id] === opt}
                        onChange={(e) => setAnswers({ ...answers, [q.id]: e.target.value })}
                      />
                      <span>{opt}</span>
                    </label>
                  ))}
                </div>
              ) : (
                <textarea
                  rows={4}
                  value={answers[q.id] ?? ''}
                  onChange={(e) => setAnswers({ ...answers, [q.id]: e.target.value })}
                  placeholder="Enter your answer..."
                  className="w-full rounded-lg border border-stone-300 p-3 text-sm outline-none focus:border-stone-900"
                />
              )}
            </div>
          ))}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-stone-900 px-6 py-2.5 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
            >
              {busy ? 'Submitting...' : 'Submit Examination'}
            </button>
          </div>
        </form>
      )}
    </PortalShell>
  );
}
