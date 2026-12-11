import React, { useEffect, useState } from 'react';
import { FilePlus2, LockKeyhole } from 'lucide-react';
import { ApiError, apiRequest, setCsrfToken } from '../api/client.ts';
import { PortalShell, StatusBadge } from '../components/PortalShell.tsx';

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
  const [stage, setStage] = useState<'login' | 'dashboard'>('login');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [setter, setSetter] = useState<SetterProfile | null>(null);
  const [topics, setTopics] = useState<TopicItem[]>([]);
  const [questions, setQuestions] = useState<SetterQuestion[]>([]);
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

  async function handleSubmitQuestion(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const created = await apiRequest<{ questionCode: string }>('/api/setter/questions', {
        method: 'POST',
        body: { ...form, marks: 1 },
      });
      setForm((prev) => ({
        ...prev,
        questionText: '',
        optionA: '',
        optionB: '',
        optionC: '',
        optionD: '',
      }));
      setInfo(`Question ${created.questionCode} submitted for review.`);
      await loadProfile();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Submission failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    await apiRequest('/api/auth/logout', { method: 'POST' }).catch(() => {});
    setCsrfToken(null);
    setSetter(null);
    setStage('login');
  }

  return (
    <PortalShell
      portalTitle="Question Setter Portal"
      roleLabel="Independent question submission (max 75 per setter · cannot self-approve)"
      onBack={onBack}
      userLabel={setter ? `${setter.setter_code} (${setter.total_submissions}/${setter.max_submissions})` : undefined}
      onLogout={stage === 'dashboard' ? handleLogout : undefined}
    >
      {error && (
        <div className="mb-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">{error}</div>
      )}
      {info && (
        <div className="mb-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {info}
        </div>
      )}

      {stage === 'login' && (
        <div className="mx-auto max-w-md rounded-2xl border border-stone-200 bg-white p-6">
          <div className="mb-4 flex items-center gap-2">
            <LockKeyhole className="h-5 w-5 text-stone-700" />
            <h2 className="text-base font-semibold">Independent Setter Sign In</h2>
          </div>
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Setter Username or Mobile</label>
              <input
                type="text"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm outline-none focus:border-stone-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-stone-700">Password</label>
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
        </div>
      )}

      {stage === 'dashboard' && setter && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
            <div className="rounded-2xl border border-stone-200 bg-white p-5">
              <div className="text-xs text-stone-500">Setter Code</div>
              <div className="mt-1 text-xl font-semibold">{setter.setter_code}</div>
            </div>
            <div className="rounded-2xl border border-stone-200 bg-white p-5">
              <div className="text-xs text-stone-500">Submission Quota</div>
              <div className="mt-1 text-xl font-semibold">
                {setter.total_submissions} / {setter.max_submissions}
              </div>
            </div>
            <div className="rounded-2xl border border-stone-200 bg-white p-5">
              <div className="text-xs text-stone-500">Specialty</div>
              <div className="mt-1 text-sm font-semibold">{setter.subject_specialty}</div>
            </div>
          </div>

          <form onSubmit={handleSubmitQuestion} className="rounded-2xl border border-stone-200 bg-white p-6 space-y-4">
            <div className="flex items-center gap-2">
              <FilePlus2 className="h-4 w-4 text-stone-700" />
              <h2 className="text-base font-semibold">Submit 1-Mark Question</h2>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-stone-700">Topic</label>
                <select
                  required
                  value={form.topicId}
                  onChange={(e) => setForm({ ...form, topicId: e.target.value })}
                  className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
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
                  <label className="mb-1 block text-xs font-medium text-stone-700">Difficulty</label>
                  <select
                    value={form.difficulty}
                    onChange={(e) => setForm({ ...form, difficulty: e.target.value as 'easy' | 'medium' | 'hard' })}
                    className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
                  >
                    <option value="easy">Easy</option>
                    <option value="medium">Medium</option>
                    <option value="hard">Hard</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-stone-700">Correct Option</label>
                  <select
                    value={form.correctAnswer}
                    onChange={(e) => setForm({ ...form, correctAnswer: e.target.value as 'A' | 'B' | 'C' | 'D' })}
                    className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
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
              <label className="mb-1 block text-xs font-medium text-stone-700">Question Text</label>
              <textarea
                required
                minLength={8}
                rows={2}
                value={form.questionText}
                onChange={(e) => setForm({ ...form, questionText: e.target.value })}
                className="w-full rounded-lg border border-stone-300 px-3 py-2 text-sm"
              />
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <input
                type="text"
                required
                placeholder="Option A"
                value={form.optionA}
                onChange={(e) => setForm({ ...form, optionA: e.target.value })}
                className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
              />
              <input
                type="text"
                required
                placeholder="Option B"
                value={form.optionB}
                onChange={(e) => setForm({ ...form, optionB: e.target.value })}
                className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
              />
              <input
                type="text"
                required
                placeholder="Option C"
                value={form.optionC}
                onChange={(e) => setForm({ ...form, optionC: e.target.value })}
                className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
              />
              <input
                type="text"
                required
                placeholder="Option D"
                value={form.optionD}
                onChange={(e) => setForm({ ...form, optionD: e.target.value })}
                className="rounded-lg border border-stone-300 px-3 py-2 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={busy || setter.total_submissions >= setter.max_submissions}
              className="rounded-lg bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800 disabled:opacity-50"
            >
              Submit Question (1 Mark)
            </button>
          </form>

          <div className="rounded-2xl border border-stone-200 bg-white p-6">
            <h2 className="mb-3 text-base font-semibold">My Submissions ({questions.length})</h2>
            <div className="space-y-2 text-xs">
              {questions.map((q) => (
                <div key={q.id} className="rounded-xl border border-stone-100 p-3 flex items-start justify-between gap-3">
                  <div>
                    <div className="font-medium">
                      {q.question_code} · {q.topic_code} ({q.difficulty})
                    </div>
                    <div className="mt-1 text-stone-700">{q.question_text}</div>
                    {q.review_notes && <div className="mt-1 text-stone-500">Review note: {q.review_notes}</div>}
                  </div>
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
              ))}
            </div>
          </div>
        </div>
      )}
    </PortalShell>
  );
}
