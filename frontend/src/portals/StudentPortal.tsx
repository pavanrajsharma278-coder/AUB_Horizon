import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Bookmark,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  Clock,
  FileLock2,
  GraduationCap,
  History,
  KeyRound,
  LayoutDashboard,
  RefreshCw,
  Settings,
  Smartphone,
  User,
  WifiOff,
} from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { ConfirmDialog, PortalShell, StatusBadge, type NavItem } from '../components/PortalShell.tsx';
import { AccountSettingsPanel, ProfilePanel } from '../components/AccountPanels.tsx';

interface CatalogData {
  centres: Array<{ id: string; code: string; name: string; location: string }>;
  exams: Array<{ id: string; exam_code: string; title: string; subject_name: string }>;
}

interface SubmissionHistoryItem {
  submissionId: string;
  examId: string;
  examCode: string;
  title: string;
  subjectName: string;
  centreCode: string;
  centreName: string;
  submissionMode: string;
  receiptSha256: string;
  answeredCount: number;
  submittedAt: string;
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
    rules: Record<string, unknown>;
    submissionId: string | null;
    submittedAt: string | null;
    submissionMode: string | null;
    receiptSha256: string | null;
    hasActiveDraft: boolean;
    draftLastSavedAt: string | null;
    releaseAuthorized: boolean;
    releaseReason: string;
    approvalsCount: number;
    paperLifecycleState?: string;
    lockdownActive?: boolean;
    withinExamWindow: boolean;
    canStartExam: boolean;
  }>;
  history: SubmissionHistoryItem[];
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
  sessionState: {
    startedAt: string;
    serverDeadlineAt: string;
    serverNow: string;
    answers: Record<string, string>;
    markedForReview: string[];
    currentQuestionIndex: number;
    lastSavedAt: string;
  };
}

interface SubmissionReceipt {
  submissionId: string;
  examTitle: string;
  submittedAt: string;
  submissionMode: 'manual' | 'auto_expired';
  answeredCount: number;
  totalQuestions: number;
  receiptSha256: string;
}

function formatCountdown(targetIso: string, serverNowMs: number): string {
  const diff = Date.parse(targetIso) - serverNowMs;
  if (diff <= 0) return '00:00:00';
  const totalSec = Math.floor(diff / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  return [hrs, mins, secs].map((n) => String(n).padStart(2, '0')).join(':');
}

export function StudentPortal({ onBack }: { onBack: () => void }) {
  const [authTab, setAuthTab] = useState<'login' | 'register' | 'reset'>('login');
  const [stage, setStage] = useState<'auth' | 'otp' | 'dashboard' | 'exam' | 'receipt'>('auth');
  const [nav, setNav] = useState<'dashboard' | 'exams' | 'history' | 'profile' | 'settings'>('dashboard');
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Login & OTP
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [challengeId, setChallengeId] = useState('');
  const [maskedPhone, setMaskedPhone] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [devMockOtp, setDevMockOtp] = useState<string | null>(null);

  // Registration & Password Reset
  const [catalog, setCatalog] = useState<CatalogData>({ centres: [], exams: [] });
  const [regForm, setRegForm] = useState({
    fullName: '',
    registrationNumber: '',
    phone: '',
    password: '',
    centreId: '',
    examId: '',
  });
  const [resetStep, setResetStep] = useState<'request' | 'confirm'>('request');
  const [resetForm, setResetForm] = useState({
    identifier: '',
    challengeId: '',
    maskedPhone: '',
    devMockOtp: '' as string | null,
    otpCode: '',
    newPassword: '',
    confirmPassword: '',
  });

  // Dashboard & Exam Workspace
  const [dashboard, setDashboard] = useState<StudentDashboard | null>(null);
  const [activePaper, setActivePaper] = useState<WatermarkedPaper | null>(null);
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [markedIds, setMarkedIds] = useState<string[]>([]);
  const [questionIdx, setQuestionIdx] = useState(0);
  const [syncStatus, setSyncStatus] = useState<'saved' | 'saving' | 'offline_buffered'>('saved');
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null);
  const [confirmSubmitOpen, setConfirmSubmitOpen] = useState(false);
  const [receipt, setReceipt] = useState<SubmissionReceipt | null>(null);

  // Server clock offset so client clock tampering does not distort countdown display
  const [serverOffsetMs, setServerOffsetMs] = useState(0);
  const [nowMs, setNowMs] = useState(Date.now());
  const autoSubmittedRef = useRef(false);

  const serverNowMs = nowMs + serverOffsetMs;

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

    apiRequest<{ role: string; otpVerified: boolean }>('/api/auth/me')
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

  const syncDraftToServer = useCallback(
    async (
      examId: string,
      nextAnswers: Record<string, string>,
      nextMarked: string[],
      nextIndex: number
    ) => {
      setSyncStatus('saving');
      const localKey = `aegis_draft_${examId}`;
      try {
        window.sessionStorage.setItem(
          localKey,
          JSON.stringify({ answers: nextAnswers, markedForReview: nextMarked, currentQuestionIndex: nextIndex })
        );
      } catch {
        // Ignore storage error
      }

      try {
        const res = await apiRequest<{
          saved: boolean;
          lastSavedAt: string;
          serverNow: string;
        }>(`/api/student/exams/${examId}/draft`, {
          method: 'PUT',
          body: {
            answers: nextAnswers,
            markedForReview: nextMarked,
            currentQuestionIndex: nextIndex,
          },
        });
        setServerOffsetMs(Date.parse(res.serverNow) - Date.now());
        setLastSavedAt(res.lastSavedAt);
        setSyncStatus('saved');
      } catch (err) {
        if (err instanceof ApiError && (err.status === 403 || err.status === 409)) {
          // Server deadline expired or already submitted -> refresh dashboard cleanly
          setSyncStatus('saved');
          const d = await apiRequest<StudentDashboard>('/api/student/dashboard').catch(() => null);
          if (d) {
            const sub = d.history.find((h) => h.examId === examId);
            if (sub && activePaper) {
              setReceipt({
                submissionId: sub.submissionId,
                examTitle: activePaper.paper.title,
                submittedAt: sub.submittedAt,
                submissionMode: 'auto_expired',
                answeredCount: sub.answeredCount,
                totalQuestions: activePaper.paper.questions.length,
                receiptSha256: sub.receiptSha256,
              });
              setActivePaper(null);
              setStage('receipt');
              return;
            }
            setDashboard(d);
            setActivePaper(null);
            setStage('dashboard');
          }
          setError(err.message);
          return;
        }
        setSyncStatus('offline_buffered');
      }
    },
    [activePaper]
  );

  // Debounced auto-save on answer / review change
  useEffect(() => {
    if (stage !== 'exam' || !activePaper) return;
    const timer = setTimeout(() => {
      void syncDraftToServer(activePaper.examId, answers, markedIds, questionIdx);
    }, 500);
    return () => clearTimeout(timer);
  }, [stage, activePaper, answers, markedIds, questionIdx, syncDraftToServer]);

  // Periodic 15-second sync + connectivity recovery listener
  useEffect(() => {
    if (stage !== 'exam' || !activePaper) return;
    const interval = setInterval(() => {
      void syncDraftToServer(activePaper.examId, answers, markedIds, questionIdx);
    }, 15_000);
    const onOnline = () => {
      void syncDraftToServer(activePaper.examId, answers, markedIds, questionIdx);
    };
    window.addEventListener('online', onOnline);
    return () => {
      clearInterval(interval);
      window.removeEventListener('online', onOnline);
    };
  }, [stage, activePaper, answers, markedIds, questionIdx, syncDraftToServer]);

  // Automatic submission when server-authoritative timer reaches 00:00:00
  useEffect(() => {
    if (stage !== 'exam' || !activePaper) return;
    const remainingMs = Date.parse(activePaper.sessionState.serverDeadlineAt) - serverNowMs;
    if (remainingMs <= 0 && !autoSubmittedRef.current) {
      autoSubmittedRef.current = true;
      void handleFinalSubmit(true);
    }
  }, [stage, activePaper, serverNowMs]);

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
      setInfo('A new 6-digit SMS verification code has been dispatched.');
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
      setInfo('Candidate account created. Sign in with your Registration Number or Mobile and verify SMS OTP.');
      setAuthTab('login');
      setIdentifier(regForm.registrationNumber);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Registration failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestPasswordReset(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const res = await apiRequest<{
        challengeId: string;
        maskedPhone: string;
        delivery: { mode: string; devMockOtp?: string };
      }>('/api/auth/student/forgot-password', {
        method: 'POST',
        body: { identifier: resetForm.identifier },
      });
      setResetForm((prev) => ({
        ...prev,
        challengeId: res.challengeId,
        maskedPhone: res.maskedPhone,
        devMockOtp: res.delivery.mode === 'dev_mock' ? res.delivery.devMockOtp ?? null : null,
      }));
      setResetStep('confirm');
      setInfo(`SMS verification code dispatched to ${res.maskedPhone}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password reset request failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmPasswordReset(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (resetForm.newPassword !== resetForm.confirmPassword) {
      setError('Password and confirmation do not match.');
      return;
    }
    setBusy(true);
    try {
      await apiRequest('/api/auth/student/reset-password', {
        method: 'POST',
        body: {
          identifier: resetForm.identifier,
          challengeId: resetForm.challengeId,
          otpCode: resetForm.otpCode,
          newPassword: resetForm.newPassword,
          confirmPassword: resetForm.confirmPassword,
        },
      });
      setIdentifier(resetForm.identifier);
      setPassword('');
      setResetStep('request');
      setResetForm({
        identifier: '',
        challengeId: '',
        maskedPhone: '',
        devMockOtp: null,
        otpCode: '',
        newPassword: '',
        confirmPassword: '',
      });
      setAuthTab('login');
      setInfo('Password reset successfully. Sign in with your new password.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password reset failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleStartExam(examId: string) {
    setError(null);
    setInfo(null);
    setBusy(true);
    autoSubmittedRef.current = false;
    try {
      const tokenRes = await apiRequest<{ accessToken: string }>(
        `/api/student/exams/${examId}/access-token`,
        { method: 'POST', body: {} }
      );
      const paper = await apiRequest<WatermarkedPaper>(`/api/student/exams/${examId}/paper`, {
        method: 'POST',
        body: { accessToken: tokenRes.accessToken },
      });

      setServerOffsetMs(Date.parse(paper.sessionState.serverNow) - Date.now());
      let restoredAnswers = paper.sessionState.answers ?? {};
      let restoredMarked = paper.sessionState.markedForReview ?? [];
      let restoredIdx = paper.sessionState.currentQuestionIndex ?? 0;

      // Recover unsynced local buffer if student reconnected after sudden offline drop
      try {
        const localRaw = window.sessionStorage.getItem(`aegis_draft_${examId}`);
        if (localRaw) {
          const parsed = JSON.parse(localRaw) as {
            answers?: Record<string, string>;
            markedForReview?: string[];
            currentQuestionIndex?: number;
          };
          if (parsed.answers && Object.keys(parsed.answers).length > Object.keys(restoredAnswers).length) {
            restoredAnswers = { ...restoredAnswers, ...parsed.answers };
            restoredMarked = parsed.markedForReview ?? restoredMarked;
            restoredIdx = parsed.currentQuestionIndex ?? restoredIdx;
          }
        }
      } catch {
        // Ignore sessionStorage error
      }

      setActivePaper(paper);
      setAnswers(restoredAnswers);
      setMarkedIds(restoredMarked);
      setQuestionIdx(Math.min(restoredIdx, Math.max(0, paper.paper.questions.length - 1)));
      setLastSavedAt(paper.sessionState.lastSavedAt);
      setSyncStatus('saved');
      setStage('exam');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to open examination paper.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFinalSubmit(isAutoExpire = false) {
    if (!activePaper) return;
    setError(null);
    setConfirmSubmitOpen(false);
    setBusy(true);
    const examTitle = activePaper.paper.title;
    const totalQuestions = activePaper.paper.questions.length;
    const examId = activePaper.examId;
    try {
      const res = await apiRequest<{
        submissionId: string;
        submittedAt: string;
        submissionMode: 'manual' | 'auto_expired';
        answeredCount: number;
        receiptSha256: string;
      }>(`/api/student/exams/${examId}/submit`, {
        method: 'POST',
        body: { answers },
      });
      try {
        window.sessionStorage.removeItem(`aegis_draft_${examId}`);
      } catch {
        // Ignore
      }
      setReceipt({
        submissionId: res.submissionId,
        examTitle,
        submittedAt: res.submittedAt,
        submissionMode: res.submissionMode,
        answeredCount: res.answeredCount,
        totalQuestions,
        receiptSha256: res.receiptSha256,
      });
      setActivePaper(null);
      setStage('receipt');
    } catch (err) {
      // If deadline just elapsed on server, check dashboard history for auto-finalized submission
      if (isAutoExpire) {
        const d = await apiRequest<StudentDashboard>('/api/student/dashboard').catch(() => null);
        const sub = d?.history.find((h) => h.examId === examId);
        if (sub) {
          setReceipt({
            submissionId: sub.submissionId,
            examTitle,
            submittedAt: sub.submittedAt,
            submissionMode: 'auto_expired',
            answeredCount: sub.answeredCount,
            totalQuestions,
            receiptSha256: sub.receiptSha256,
          });
          setActivePaper(null);
          setStage('receipt');
          setBusy(false);
          return;
        }
      }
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
    setReceipt(null);
    setStage('auth');
  }

  const navItems: NavItem[] = useMemo(
    () => [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'exams', label: 'Examinations', icon: GraduationCap, badge: dashboard?.exams.length ?? 0 },
      { id: 'history', label: 'Exam History', icon: History, badge: dashboard?.history.length ?? 0 },
      { id: 'profile', label: 'Profile', icon: User },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
    [dashboard]
  );

  const isAuthenticated = stage === 'dashboard' || stage === 'exam' || stage === 'receipt';
  const currentQuestion = activePaper?.paper.questions[questionIdx];
  const answeredCount = activePaper
    ? activePaper.paper.questions.filter((q) => Boolean(answers[q.id]?.trim())).length
    : 0;

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Student Portal"
      userLabel={dashboard?.student.fullName}
      navItems={navItems}
      activeNav={nav}
      onSelectNav={(id) => {
        setNav(id as typeof nav);
        if (stage === 'receipt') setStage('dashboard');
      }}
      authenticated={isAuthenticated}
      hideSidebar={stage === 'exam'}
      onBack={!isAuthenticated ? onBack : undefined}
      onLogout={isAuthenticated ? handleLogout : undefined}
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

      {stage === 'auth' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-6 flex gap-1 rounded-xl bg-zinc-100 p-1 dark:bg-zinc-900">
            {(
              [
                ['login', 'Sign In'],
                ['register', 'Register'],
                ['reset', 'Reset Password'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => {
                  setError(null);
                  setAuthTab(key);
                }}
                className={`flex-1 rounded-lg py-2 text-xs font-medium transition-colors ${
                  authTab === key
                    ? 'bg-white text-zinc-900 shadow-xs dark:bg-[#17191e] dark:text-zinc-100'
                    : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {authTab === 'login' && (
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              <div>
                <h1 className="text-lg font-semibold">Candidate Sign In</h1>
                <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">
                  Two-step verification: password followed by SMS OTP.
                </p>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Registration Number or Mobile
                </label>
                <input
                  type="text"
                  required
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="REG-101-001 or +919900001001"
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
                className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-700 disabled:opacity-50"
              >
                {busy ? 'Verifying...' : 'Continue to SMS OTP'}
              </button>
            </form>
          )}

          {authTab === 'register' && (
            <form onSubmit={handleRegister} className="space-y-3.5">
              <div>
                <h1 className="text-lg font-semibold">Candidate Registration</h1>
                <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">
                  Register with your assigned examination centre and mobile number.
                </p>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">Full Name</label>
                <input
                  type="text"
                  required
                  value={regForm.fullName}
                  onChange={(e) => setRegForm({ ...regForm, fullName: e.target.value })}
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Registration Number
                </label>
                <input
                  type="text"
                  required
                  value={regForm.registrationNumber}
                  onChange={(e) => setRegForm({ ...regForm, registrationNumber: e.target.value })}
                  placeholder="REG-101-099"
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Mobile Number (E.164)
                </label>
                <input
                  type="text"
                  required
                  value={regForm.phone}
                  onChange={(e) => setRegForm({ ...regForm, phone: e.target.value })}
                  placeholder="+919876543210"
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Assigned Centre
                </label>
                <select
                  value={regForm.centreId}
                  onChange={(e) => setRegForm({ ...regForm, centreId: e.target.value })}
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                >
                  {catalog.centres.slice(0, 50).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.code} — {c.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Assigned Examination
                </label>
                <select
                  value={regForm.examId}
                  onChange={(e) => setRegForm({ ...regForm, examId: e.target.value })}
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                >
                  {catalog.exams.map((ex) => (
                    <option key={ex.id} value={ex.id}>
                      {ex.exam_code} — {ex.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Password (min 10 chars)
                </label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={regForm.password}
                  onChange={(e) => setRegForm({ ...regForm, password: e.target.value })}
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {busy ? 'Creating Account...' : 'Register Candidate'}
              </button>
            </form>
          )}

          {authTab === 'reset' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-lg font-semibold">Reset Student Password</h1>
                <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">
                  Verify your registered mobile number via SMS OTP to set a new password.
                </p>
              </div>
              {resetStep === 'request' ? (
                <form onSubmit={handleRequestPasswordReset} className="space-y-3.5">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                      Registration Number or Mobile
                    </label>
                    <input
                      type="text"
                      required
                      value={resetForm.identifier}
                      onChange={(e) => setResetForm({ ...resetForm, identifier: e.target.value })}
                      placeholder="REG-101-001"
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2.5 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                  >
                    {busy ? 'Sending SMS OTP...' : 'Send Reset OTP'}
                  </button>
                </form>
              ) : (
                <form onSubmit={handleConfirmPasswordReset} className="space-y-3.5">
                  {resetForm.devMockOtp && (
                    <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200">
                      <strong>Local Dev Testing Mode:</strong> SMS OTP is{' '}
                      <span className="font-mono font-bold">{resetForm.devMockOtp}</span>
                    </div>
                  )}
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                      6-Digit SMS OTP
                    </label>
                    <input
                      type="text"
                      required
                      pattern="\d{6}"
                      maxLength={6}
                      value={resetForm.otpCode}
                      onChange={(e) => setResetForm({ ...resetForm, otpCode: e.target.value })}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-center font-mono text-base tracking-widest outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                      New Password (min 10 chars)
                    </label>
                    <input
                      type="password"
                      required
                      minLength={10}
                      value={resetForm.newPassword}
                      onChange={(e) => setResetForm({ ...resetForm, newPassword: e.target.value })}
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
                      value={resetForm.confirmPassword}
                      onChange={(e) => setResetForm({ ...resetForm, confirmPassword: e.target.value })}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                  >
                    {busy ? 'Resetting...' : 'Verify OTP & Reset Password'}
                  </button>
                </form>
              )}
            </div>
          )}
        </div>
      )}

      {stage === 'otp' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-3 flex items-center gap-2.5">
            <Smartphone className="h-5 w-5 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold">Mobile SMS OTP Verification</h2>
          </div>
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">
            Enter the 6-digit verification code sent to <span className="font-mono font-medium">{maskedPhone}</span>.
          </p>

          {devMockOtp && (
            <div className="mb-4 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200">
              <strong>Local Development Testing Mode:</strong> Real SMS gateway disabled in dev mode. Test OTP:{' '}
              <span className="font-mono font-bold">{devMockOtp}</span>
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
              placeholder="000000"
              className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-3 text-center font-mono text-lg tracking-widest outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
            />
            <div className="flex gap-2">
              <button
                type="submit"
                disabled={busy}
                className="flex-1 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {busy ? 'Verifying...' : 'Verify & Enter'}
              </button>
              <button
                type="button"
                onClick={handleResendOtp}
                className="rounded-xl border border-zinc-200 px-3.5 py-2.5 text-sm font-medium text-zinc-700 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
              >
                Resend
              </button>
            </div>
          </form>
        </div>
      )}

      {stage === 'dashboard' && dashboard && (
        <>
          {nav === 'profile' && <ProfilePanel />}
          {nav === 'settings' && <AccountSettingsPanel />}

          {nav === 'history' && (
            <div className="space-y-5">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Examination History</h1>
                <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                  Immutable submission receipts and server-verified timestamps.
                </p>
              </div>
              {dashboard.history.length === 0 ? (
                <div className="rounded-2xl border border-zinc-200 bg-white p-8 text-center text-sm text-zinc-500 dark:border-zinc-800 dark:bg-[#17191e] dark:text-zinc-400">
                  No completed examination submissions yet.
                </div>
              ) : (
                <div className="overflow-x-auto rounded-2xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-[#17191e]">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-zinc-200 text-xs uppercase text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
                      <tr>
                        <th className="px-5 py-3">Exam</th>
                        <th className="px-5 py-3">Centre</th>
                        <th className="px-5 py-3">Mode</th>
                        <th className="px-5 py-3">Answered</th>
                        <th className="px-5 py-3">Submitted At</th>
                        <th className="px-5 py-3">Receipt Hash</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                      {dashboard.history.map((h) => (
                        <tr key={h.submissionId}>
                          <td className="px-5 py-3.5">
                            <div className="font-medium">{h.title}</div>
                            <div className="font-mono text-xs text-zinc-500">{h.examCode}</div>
                          </td>
                          <td className="px-5 py-3.5 text-xs">{h.centreCode}</td>
                          <td className="px-5 py-3.5">
                            <StatusBadge tone={h.submissionMode === 'auto_expired' ? 'warning' : 'success'}>
                              {h.submissionMode === 'auto_expired' ? 'Auto-Submitted' : 'Manual Submit'}
                            </StatusBadge>
                          </td>
                          <td className="px-5 py-3.5 text-xs">{h.answeredCount} answers</td>
                          <td className="px-5 py-3.5 text-xs text-zinc-500">
                            {new Date(h.submittedAt).toLocaleString()}
                          </td>
                          <td className="px-5 py-3.5 font-mono text-xs text-zinc-500">
                            {h.receiptSha256 ? `${h.receiptSha256.slice(0, 14)}...` : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {(nav === 'dashboard' || nav === 'exams') && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h1 className="text-xl font-semibold tracking-tight">
                    {nav === 'dashboard' ? `Welcome, ${dashboard.student.fullName}` : 'Assigned Examinations'}
                  </h1>
                  <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                    Registration:{' '}
                    <span className="font-mono font-medium text-zinc-800 dark:text-zinc-200">
                      {dashboard.student.registrationNumber}
                    </span>{' '}
                    · Centre {dashboard.student.centre.code} ({dashboard.student.centre.name})
                  </p>
                </div>
                <StatusBadge tone="success">
                  <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                  SMS OTP Verified
                </StatusBadge>
              </div>

              {nav === 'dashboard' && (
                <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500 dark:text-zinc-400">Assigned Exams</div>
                    <div className="mt-1 text-2xl font-semibold">{dashboard.exams.length}</div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500 dark:text-zinc-400">Ready to Start</div>
                    <div className="mt-1 text-2xl font-semibold text-blue-600 dark:text-blue-400">
                      {dashboard.exams.filter((e) => e.canStartExam).length}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                    <div className="text-xs text-zinc-500 dark:text-zinc-400">Completed</div>
                    <div className="mt-1 text-2xl font-semibold">{dashboard.history.length}</div>
                  </div>
                </div>
              )}

              <div className="space-y-4">
                {dashboard.exams.map((ex) => (
                  <div
                    key={ex.examId}
                    className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-zinc-500">{ex.examCode}</span>
                          <StatusBadge
                            tone={ex.lockdownActive ? 'danger' : ex.releaseAuthorized ? 'success' : 'warning'}
                          >
                            {ex.lockdownActive
                              ? `EMERGENCY HOLD (${ex.paperLifecycleState})`
                              : ex.releaseAuthorized
                                ? 'Paper Released (3/5 Verified)'
                                : `Pending Release (${ex.approvalsCount}/3)`}
                          </StatusBadge>
                          {ex.hasActiveDraft && !ex.submittedAt && (
                            <StatusBadge tone="info">In Progress · Auto-Saved</StatusBadge>
                          )}
                          {ex.submittedAt && (
                            <StatusBadge tone="success">
                              Submitted ({ex.submissionMode === 'auto_expired' ? 'Auto' : 'Manual'})
                            </StatusBadge>
                          )}
                        </div>
                        <h3 className="text-base font-semibold">{ex.title}</h3>
                        <p className="text-xs text-zinc-500 dark:text-zinc-400">
                          Subject: {ex.subjectName} · Duration: {ex.durationMinutes} mins · Window:{' '}
                          {new Date(ex.scheduledStart).toLocaleTimeString()} –{' '}
                          {new Date(ex.scheduledEnd).toLocaleTimeString()}
                        </p>
                      </div>

                      <div className="flex flex-col items-end gap-2">
                        <button
                          type="button"
                          disabled={!ex.canStartExam || busy}
                          onClick={() => handleStartExam(ex.examId)}
                          className="inline-flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-zinc-200 disabled:text-zinc-500 dark:disabled:bg-zinc-800 dark:disabled:text-zinc-500"
                        >
                          <KeyRound className="h-4 w-4" />
                          {ex.submittedAt
                            ? 'Submitted'
                            : ex.hasActiveDraft
                              ? 'Resume Examination'
                              : 'Start Examination'}
                        </button>
                        {!ex.releaseAuthorized && !ex.submittedAt && (
                          <span className="text-xs text-zinc-500 dark:text-zinc-400">{ex.releaseReason}</span>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {/* Distraction-Free Examination Workspace */}
      {stage === 'exam' && activePaper && currentQuestion && (
        <div className="space-y-5">
          {/* Top Exam Status Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-zinc-200 bg-white px-5 py-4 dark:border-zinc-800 dark:bg-[#17191e]">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <h2 className="truncate text-base font-semibold">{activePaper.paper.title}</h2>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-3 text-xs text-zinc-500 dark:text-zinc-400">
                <span>
                  Answered: <strong>{answeredCount}</strong> / {activePaper.paper.questions.length}
                </span>
                <span className="font-mono">WM: {activePaper.watermark.watermarkTag}</span>
                {syncStatus === 'saving' && (
                  <span className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400">
                    <RefreshCw className="h-3 w-3 animate-spin" />
                    Saving...
                  </span>
                )}
                {syncStatus === 'saved' && lastSavedAt && (
                  <span className="text-emerald-600 dark:text-emerald-400">
                    Auto-saved {new Date(lastSavedAt).toLocaleTimeString()}
                  </span>
                )}
                {syncStatus === 'offline_buffered' && (
                  <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
                    <WifiOff className="h-3 w-3" />
                    Offline — buffered locally, retrying sync
                  </span>
                )}
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div className="rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-right dark:border-zinc-700 dark:bg-zinc-900">
                <div className="text-[10px] uppercase tracking-wider text-zinc-500">Time Remaining</div>
                <div className="flex items-center gap-1.5 font-mono text-base font-semibold text-blue-600 dark:text-blue-400">
                  <Clock className="h-4 w-4" />
                  {formatCountdown(activePaper.sessionState.serverDeadlineAt, serverNowMs)}
                </div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmSubmitOpen(true)}
                className="rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                Finish & Submit
              </button>
            </div>
          </div>

          <div className="grid gap-5 lg:grid-cols-[1fr_280px]">
            {/* Focused Single-Question Card */}
            <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
              <div className="mb-4 flex items-center justify-between border-b border-zinc-100 pb-3 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold uppercase tracking-wider text-zinc-500">
                    Question {questionIdx + 1} of {activePaper.paper.questions.length}
                  </span>
                  <StatusBadge tone="neutral">{currentQuestion.marks} Mark</StatusBadge>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    setMarkedIds((prev) =>
                      prev.includes(currentQuestion.id)
                        ? prev.filter((x) => x !== currentQuestion.id)
                        : [...prev, currentQuestion.id]
                    )
                  }
                  className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors ${
                    markedIds.includes(currentQuestion.id)
                      ? 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-300'
                      : 'border-zinc-200 text-zinc-600 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800'
                  }`}
                >
                  <Bookmark className="h-3.5 w-3.5" />
                  {markedIds.includes(currentQuestion.id) ? 'Marked for Review' : 'Mark for Review'}
                </button>
              </div>

              <p className="mb-5 text-base font-medium leading-relaxed">{currentQuestion.prompt}</p>

              {currentQuestion.options ? (
                <div className="space-y-2.5">
                  {currentQuestion.options.map((opt) => {
                    const selected = answers[currentQuestion.id] === opt;
                    return (
                      <label
                        key={opt}
                        className={`flex cursor-pointer items-center gap-3 rounded-xl border px-4 py-3 text-sm transition-colors ${
                          selected
                            ? 'border-blue-600 bg-blue-50/70 text-zinc-900 dark:border-blue-500 dark:bg-blue-950/40 dark:text-zinc-100'
                            : 'border-zinc-200 hover:bg-zinc-50 dark:border-zinc-700 dark:hover:bg-zinc-800/60'
                        }`}
                      >
                        <input
                          type="radio"
                          name={currentQuestion.id}
                          value={opt}
                          checked={selected}
                          onChange={(e) => setAnswers({ ...answers, [currentQuestion.id]: e.target.value })}
                          className="accent-blue-600"
                        />
                        <span>{opt}</span>
                      </label>
                    );
                  })}
                </div>
              ) : (
                <textarea
                  rows={5}
                  value={answers[currentQuestion.id] ?? ''}
                  onChange={(e) => setAnswers({ ...answers, [currentQuestion.id]: e.target.value })}
                  placeholder="Enter your answer..."
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 p-3.5 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                />
              )}

              <div className="mt-6 flex items-center justify-between border-t border-zinc-100 pt-4 dark:border-zinc-800">
                <button
                  type="button"
                  disabled={questionIdx === 0}
                  onClick={() => setQuestionIdx((i) => Math.max(0, i - 1))}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-200 px-3.5 py-2 text-xs font-medium text-zinc-700 hover:bg-zinc-50 disabled:opacity-40 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
                >
                  <ChevronLeft className="h-4 w-4" />
                  Previous
                </button>
                <span className="font-mono text-[11px] text-zinc-400">{currentQuestion.forensicCode}</span>
                <button
                  type="button"
                  disabled={questionIdx >= activePaper.paper.questions.length - 1}
                  onClick={() =>
                    setQuestionIdx((i) => Math.min(activePaper.paper.questions.length - 1, i + 1))
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl bg-zinc-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-zinc-800 disabled:opacity-40 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
                >
                  Next
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Question Navigation Palette */}
            <aside className="rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-[#17191e]">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-zinc-500">
                  Question Navigator
                </span>
                <span className="text-xs text-zinc-500">
                  {markedIds.length} marked
                </span>
              </div>
              <div className="grid max-h-80 grid-cols-6 gap-1.5 overflow-y-auto pr-1">
                {activePaper.paper.questions.map((q, idx) => {
                  const isAnswered = Boolean(answers[q.id]?.trim());
                  const isMarked = markedIds.includes(q.id);
                  const isCurrent = idx === questionIdx;
                  return (
                    <button
                      key={q.id}
                      type="button"
                      onClick={() => setQuestionIdx(idx)}
                      className={`relative flex h-8 items-center justify-center rounded-lg border text-xs font-medium transition-colors ${
                        isCurrent
                          ? 'border-blue-600 ring-2 ring-blue-500/30'
                          : 'border-zinc-200 dark:border-zinc-700'
                      } ${
                        isAnswered
                          ? 'bg-blue-600 text-white border-blue-600'
                          : 'bg-zinc-50 text-zinc-700 hover:bg-zinc-100 dark:bg-zinc-900 dark:text-zinc-300'
                      }`}
                    >
                      {idx + 1}
                      {isMarked && (
                        <span className="absolute -top-1 -right-1 h-2.5 w-2.5 rounded-full bg-amber-500 ring-2 ring-white dark:ring-[#17191e]" />
                      )}
                    </button>
                  );
                })}
              </div>
              <div className="mt-4 space-y-1.5 border-t border-zinc-100 pt-3 text-[11px] text-zinc-500 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <span className="h-3 w-3 rounded-xs bg-blue-600" /> Answered
                </div>
                <div className="flex items-center gap-2">
                  <span className="h-3 w-3 rounded-xs border border-zinc-300 bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900" />{' '}
                  Unanswered
                </div>
                <div className="flex items-center gap-2">
                  <span className="h-2.5 w-2.5 rounded-full bg-amber-500" /> Marked for review
                </div>
              </div>
            </aside>
          </div>

          <ConfirmDialog
            open={confirmSubmitOpen}
            title="Submit Final Examination?"
            description={`You have answered ${answeredCount} of ${activePaper.paper.questions.length} questions. Once submitted, your answer record is cryptographically sealed and immutable.`}
            confirmLabel="Submit Final Answers"
            tone="primary"
            busy={busy}
            onCancel={() => setConfirmSubmitOpen(false)}
            onConfirm={() => void handleFinalSubmit(false)}
          />
        </div>
      )}

      {/* Immutable Submission Confirmation Page */}
      {stage === 'receipt' && receipt && (
        <div className="mx-auto mt-6 max-w-lg rounded-2xl border border-zinc-200 bg-white p-7 dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-4 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-50 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-400">
              <ClipboardCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold">Examination Submitted</h1>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Your submission is sealed and immutable.
              </p>
            </div>
          </div>

          <dl className="space-y-3 rounded-xl border border-zinc-100 bg-zinc-50 p-4 text-xs dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">Examination</dt>
              <dd className="font-medium text-right">{receipt.examTitle}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">Submission ID</dt>
              <dd className="font-mono">{receipt.submissionId}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">Mode</dt>
              <dd>
                <StatusBadge tone={receipt.submissionMode === 'auto_expired' ? 'warning' : 'success'}>
                  {receipt.submissionMode === 'auto_expired' ? 'Automatic at Expiry' : 'Manual Final Submit'}
                </StatusBadge>
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">Answered Questions</dt>
              <dd className="font-medium">
                {receipt.answeredCount} / {receipt.totalQuestions}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">Server Timestamp</dt>
              <dd>{new Date(receipt.submittedAt).toLocaleString()}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Receipt SHA-256</dt>
              <dd className="mt-1 break-all font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                {receipt.receiptSha256}
              </dd>
            </div>
          </dl>

          <button
            type="button"
            onClick={() => {
              setReceipt(null);
              setNav('dashboard');
              void loadDashboard();
            }}
            className="mt-5 w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-700"
          >
            Return to Student Dashboard
          </button>
        </div>
      )}
    </PortalShell>
  );
}
