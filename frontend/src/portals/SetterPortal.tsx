import React, { useEffect, useMemo, useState } from 'react';
import {
  BookOpen,
  Edit3,
  FilePlus2,
  LayoutDashboard,
  LockKeyhole,
  Search,
  Settings,
  User,
  X,
} from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge, type NavItem } from '../components/PortalShell.tsx';
import { AccountSettingsPanel, ProfilePanel } from '../components/AccountPanels.tsx';

interface SetterProfile {
  setter_id: string;
  setter_code: string;
  subject_specialty: string;
  max_submissions: number;
  status: string;
  total_submissions: number;
}

interface TopicItem {
  id: string;
  topic_number: number;
  code: string;
  name: string;
}

interface SetterQuestion {
  id: string;
  question_code: string;
  topic_id: string;
  topic_code: string;
  topic_name: string;
  question_text: string;
  option_a: string;
  option_b: string;
  option_c: string;
  option_d: string;
  marks: number;
  difficulty: 'easy' | 'medium' | 'hard';
  approval_status: 'submitted' | 'approved' | 'rejected' | 'archived';
  review_notes: string | null;
  created_at: string;
}

export function SetterPortal({ onBack }: { onBack: () => void }) {
  const [stage, setStage] = useState<'login' | 'setup' | 'dashboard'>('login');
  const [nav, setNav] = useState<'dashboard' | 'qbank' | 'profile' | 'settings'>('dashboard');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [setupForm, setSetupForm] = useState({
    setterId: '',
    setupCode: '',
    newPassword: '',
    confirmPassword: '',
  });
  const [setter, setSetter] = useState<SetterProfile | null>(null);
  const [topics, setTopics] = useState<TopicItem[]>([]);
  const [questions, setQuestions] = useState<SetterQuestion[]>([]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'submitted' | 'approved' | 'rejected' | 'archived'>('all');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState({
    topicId: '',
    questionText: '',
    optionA: '',
    optionB: '',
    optionC: '',
    optionD: '',
    correctAnswer: 'A' as 'A' | 'B' | 'C' | 'D',
    difficulty: 'medium' as 'easy' | 'medium' | 'hard',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  async function loadProfile() {
    const res = await apiRequest<{
      setter: SetterProfile;
      topics: TopicItem[];
      questions: SetterQuestion[];
    }>('/api/setter/profile');
    setSetter(res.setter);
    setTopics(res.topics);
    setQuestions(res.questions);
    setForm((prev) => ({ ...prev, topicId: prev.topicId || res.topics[0]?.id || '' }));
    setStage('dashboard');
  }

  useEffect(() => {
    apiRequest<{ role: string }>('/api/auth/me')
      .then((me) => {
        if (me.role === 'setter') loadProfile();
      })
      .catch(() => {});
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ csrfToken: string }>('/api/auth/setter/login', {
        method: 'POST',
        body: { identifier, password },
      });
      setCsrfToken(res.csrfToken);
      await loadProfile();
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
      await apiRequest('/api/auth/setter/setup-password', {
        method: 'POST',
        body: setupForm,
      });
      setIdentifier(setupForm.setterId.trim());
      setPassword('');
      setSetupForm({ setterId: '', setupCode: '', newPassword: '', confirmPassword: '' });
      setStage('login');
      setInfo('Question setter password activated. Sign in below.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Setter password setup failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitOrUpdateQuestion(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      if (editingId) {
        await apiRequest(`/api/setter/questions/${editingId}`, {
          method: 'PUT',
          body: {
            questionText: form.questionText,
            optionA: form.optionA,
            optionB: form.optionB,
            optionC: form.optionC,
            optionD: form.optionD,
            correctAnswer: form.correctAnswer,
            difficulty: form.difficulty,
          },
        });
        setEditingId(null);
        setInfo('Question updated and re-queued for review.');
      } else {
        const created = await apiRequest<{ questionCode: string }>('/api/setter/questions', {
          method: 'POST',
          body: { ...form, marks: 1 },
        });
        setInfo(`Question ${created.questionCode} submitted for review.`);
      }
      setForm((prev) => ({
        ...prev,
        questionText: '',
        optionA: '',
        optionB: '',
        optionC: '',
        optionD: '',
      }));
      await loadProfile();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Submission failed.');
    } finally {
      setBusy(false);
    }
  }

  function startEditing(q: SetterQuestion) {
    setEditingId(q.id);
    setForm({
      topicId: q.topic_id,
      questionText: q.question_text,
      optionA: q.option_a,
      optionB: q.option_b,
      optionC: q.option_c,
      optionD: q.option_d,
      correctAnswer: 'A',
      difficulty: q.difficulty,
    });
    setNav('qbank');
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {});
    setCsrfToken(null);
    setSetter(null);
    setStage('login');
  }

  const navItems: NavItem[] = useMemo(
    () => [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'qbank', label: 'Question Bank', icon: BookOpen, badge: questions.length },
      { id: 'profile', label: 'Profile', icon: User },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
    [questions.length]
  );

  const filteredQuestions = useMemo(() => {
    const term = search.trim().toLowerCase();
    return questions.filter((q) => {
      if (statusFilter !== 'all' && q.approval_status !== statusFilter) return false;
      if (!term) return true;
      return (
        q.question_code.toLowerCase().includes(term) ||
        q.question_text.toLowerCase().includes(term) ||
        q.topic_name.toLowerCase().includes(term)
      );
    });
  }, [questions, search, statusFilter]);

  return (
    <PortalShell
      portalTitle="AegisExam"
      roleLabel="Question Setter Portal"
      userLabel={setter ? setter.setter_code : undefined}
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
          <div className="mb-4 flex items-center gap-2">
            <LockKeyhole className="h-5 w-5 text-blue-600 dark:text-blue-400" />
            <div>
              <h1 className="text-lg font-semibold">Question Setter Sign In</h1>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Isolated submissions (max 75/setter, cannot self-approve).
              </p>
            </div>
          </div>
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Setter Username or Mobile
              </label>
              <input
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="setter.01"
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
              onClick={() => setStage('setup')}
              className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
            >
              First time here? Activate setter account
            </button>
          </div>
        </div>
      )}

      {stage === 'setup' && (
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <h1 className="text-lg font-semibold">Setter Account Activation</h1>
          <p className="mt-1 mb-5 text-xs text-zinc-500 dark:text-zinc-400">
            Enter your Setter Username or Setter Code (e.g. SET-01) and single-use setup code.
          </p>
          <form onSubmit={handleFirstTimeSetup} className="space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Setter Username or Code
              </label>
              <input
                type="text"
                required
                value={setupForm.setterId}
                onChange={(e) => setSetupForm({ ...setupForm, setterId: e.target.value })}
                placeholder="setter.01 or SET-01"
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
                Password (min 10 chars)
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
              {busy ? 'Activating...' : 'Activate Setter Account'}
            </button>
          </form>
          <div className="mt-4 border-t border-zinc-100 pt-4 text-center dark:border-zinc-800">
            <button type="button" onClick={() => setStage('login')} className="text-xs text-zinc-500 hover:underline">
              Back to Sign In
            </button>
          </div>
        </div>
      )}

      {stage === 'dashboard' && setter && (
        <>
          {nav === 'profile' && <ProfilePanel />}
          {nav === 'settings' && <AccountSettingsPanel />}

          {nav === 'dashboard' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-xl font-semibold tracking-tight">Setter Overview ({setter.setter_code})</h1>
                <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                  Specialty: {setter.subject_specialty} · Independent submission limit: {setter.max_submissions}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">Submitted Quota</div>
                  <div className="mt-1 text-2xl font-semibold">
                    {setter.total_submissions} / {setter.max_submissions}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">Approved</div>
                  <div className="mt-1 text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                    {questions.filter((q) => q.approval_status === 'approved').length}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">Pending Review</div>
                  <div className="mt-1 text-2xl font-semibold text-blue-600 dark:text-blue-400">
                    {questions.filter((q) => q.approval_status === 'submitted').length}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-[#17191e]">
                  <div className="text-xs text-zinc-500">Rejected</div>
                  <div className="mt-1 text-2xl font-semibold text-red-600 dark:text-red-400">
                    {questions.filter((q) => q.approval_status === 'rejected').length}
                  </div>
                </div>
              </div>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                <h2 className="text-sm font-semibold">Isolation &amp; Integrity Guarantees</h2>
                <ul className="mt-2 space-y-1 text-xs text-zinc-600 dark:text-zinc-400">
                  <li>• You can only view and edit your own submissions while pending or rejected.</li>
                  <li>• Approved or archived questions are locked against direct setter modification.</li>
                  <li>• Answer keys are encrypted at rest with AES-256-GCM; setters cannot self-approve.</li>
                </ul>
              </div>
            </div>
          )}

          {nav === 'qbank' && (
            <div className="space-y-6">
              <form
                onSubmit={handleSubmitOrUpdateQuestion}
                className="space-y-4 rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <FilePlus2 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                    <h2 className="text-base font-semibold">
                      {editingId ? 'Edit Your Question Submission' : 'Submit 1-Mark Question'}
                    </h2>
                  </div>
                  {editingId && (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingId(null);
                        setForm((p) => ({
                          ...p,
                          questionText: '',
                          optionA: '',
                          optionB: '',
                          optionC: '',
                          optionD: '',
                        }));
                      }}
                      className="inline-flex items-center gap-1 text-xs text-zinc-500 hover:text-zinc-900"
                    >
                      <X className="h-3.5 w-3.5" /> Cancel Edit
                    </button>
                  )}
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">Topic</label>
                    <select
                      required
                      disabled={Boolean(editingId)}
                      value={form.topicId}
                      onChange={(e) => setForm({ ...form, topicId: e.target.value })}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                    >
                      {topics.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.code}: {t.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                        Difficulty
                      </label>
                      <select
                        value={form.difficulty}
                        onChange={(e) =>
                          setForm({ ...form, difficulty: e.target.value as 'easy' | 'medium' | 'hard' })
                        }
                        className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                      >
                        <option value="easy">Easy</option>
                        <option value="medium">Medium</option>
                        <option value="hard">Hard</option>
                      </select>
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                        Correct Option
                      </label>
                      <select
                        value={form.correctAnswer}
                        onChange={(e) =>
                          setForm({ ...form, correctAnswer: e.target.value as 'A' | 'B' | 'C' | 'D' })
                        }
                        className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-900"
                      >
                        <option value="A">A</option>
                        <option value="B">B</option>
                        <option value="C">C</option>
                        <option value="D">D</option>
                      </select>
                    </div>
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    Question Text
                  </label>
                  <textarea
                    required
                    minLength={8}
                    rows={2}
                    value={form.questionText}
                    onChange={(e) => setForm({ ...form, questionText: e.target.value })}
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 p-3 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                  />
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  {(['optionA', 'optionB', 'optionC', 'optionD'] as const).map((key, idx) => (
                    <input
                      key={key}
                      type="text"
                      required
                      placeholder={`Option ${String.fromCharCode(65 + idx)}`}
                      value={form[key]}
                      onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                      className="rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                    />
                  ))}
                </div>

                <button
                  type="submit"
                  disabled={busy || (!editingId && setter.total_submissions >= setter.max_submissions)}
                  className="rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                >
                  {busy
                    ? 'Saving...'
                    : editingId
                      ? 'Save Updated Question'
                      : setter.total_submissions >= setter.max_submissions
                        ? '75-Question Quota Reached'
                        : 'Submit Question (1 Mark)'}
                </button>
              </form>

              <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-base font-semibold">My Submissions ({filteredQuestions.length})</h2>
                  <div className="flex flex-wrap gap-2">
                    <div className="relative">
                      <Search className="absolute top-2.5 left-3 h-3.5 w-3.5 text-zinc-400" />
                      <input
                        type="text"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                        placeholder="Search code or text..."
                        className="rounded-xl border border-zinc-200 bg-zinc-50 py-1.5 pr-3 pl-8 text-xs outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
                      />
                    </div>
                    <select
                      value={statusFilter}
                      onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
                      className="rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs dark:border-zinc-700 dark:bg-zinc-900"
                    >
                      <option value="all">All Statuses</option>
                      <option value="submitted">Pending Review</option>
                      <option value="approved">Approved</option>
                      <option value="rejected">Rejected</option>
                      <option value="archived">Archived</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-3">
                  {filteredQuestions.slice(0, 50).map((q) => (
                    <div
                      key={q.id}
                      className="rounded-xl border border-zinc-100 bg-zinc-50/70 p-4 text-xs dark:border-zinc-800 dark:bg-zinc-900/50"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold">
                          {q.question_code} · {q.topic_code} ({q.difficulty})
                        </span>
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
                          {(q.approval_status === 'submitted' || q.approval_status === 'rejected') && (
                            <button
                              type="button"
                              onClick={() => startEditing(q)}
                              className="inline-flex items-center gap-1 rounded-lg border border-zinc-200 bg-white px-2 py-1 text-[11px] font-medium hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-800"
                            >
                              <Edit3 className="h-3 w-3" /> Edit
                            </button>
                          )}
                        </div>
                      </div>
                      <p className="mt-2 text-sm text-zinc-800 dark:text-zinc-200">{q.question_text}</p>
                      {q.review_notes && (
                        <p className="mt-1.5 text-[11px] text-red-600 dark:text-red-400">
                          Review note: {q.review_notes}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </PortalShell>
  );
}
