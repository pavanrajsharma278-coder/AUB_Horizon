import React, { useEffect, useState } from 'react';
import { KeyRound, Moon, ShieldCheck, Sun, User } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client.ts';
import { StatusBadge } from './PortalShell.tsx';
import { useTheme } from './ThemeContext.tsx';

interface UserProfile {
  userId: string;
  role: string;
  username: string;
  fullName: string;
  email: string | null;
  maskedPhone: string;
  phoneVerified: boolean;
  mfaEnabled: boolean;
  status: string;
  centre: { id: string; code: string; name: string } | null;
  registrationNumber: string | null;
  setterCode: string | null;
  subjectSpecialty: string | null;
  trusteeSlot: number | null;
  createdAt: string;
}

export function ProfilePanel() {
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<UserProfile>('/api/auth/profile')
      .then(setProfile)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Unable to load profile.'));
  }, []);

  if (error) {
    return (
      <div className="rounded-2xl border border-red-200 bg-red-50 p-4 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
        {error}
      </div>
    );
  }

  if (!profile) {
    return (
      <div className="rounded-2xl border border-zinc-200 bg-white p-6 text-sm text-zinc-500 dark:border-zinc-800 dark:bg-[#17191e] dark:text-zinc-400">
        Loading profile...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">User Profile</h1>
        <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
          Verified account identity and role-scoped authorization details.
        </p>
      </div>

      <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-100 pb-5 dark:border-zinc-800">
          <div className="flex items-center gap-3.5">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
              <User className="h-5 w-5" />
            </div>
            <div>
              <div className="text-base font-semibold">{profile.fullName}</div>
              <div className="font-mono text-xs text-zinc-500 dark:text-zinc-400">@{profile.username}</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <StatusBadge tone="info">{profile.role.toUpperCase()}</StatusBadge>
            <StatusBadge tone={profile.status === 'active' ? 'success' : 'danger'}>{profile.status}</StatusBadge>
          </div>
        </div>

        <dl className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-3 text-sm">
          <div>
            <dt className="text-xs text-zinc-500 dark:text-zinc-400">Mobile (Masked)</dt>
            <dd className="mt-1 font-mono font-medium">{profile.maskedPhone}</dd>
          </div>
          <div>
            <dt className="text-xs text-zinc-500 dark:text-zinc-400">Phone Verification</dt>
            <dd className="mt-1">
              <StatusBadge tone={profile.phoneVerified ? 'success' : 'warning'}>
                {profile.phoneVerified ? 'Verified' : 'Pending'}
              </StatusBadge>
            </dd>
          </div>
          <div>
            <dt className="text-xs text-zinc-500 dark:text-zinc-400">Authenticator MFA</dt>
            <dd className="mt-1">
              <StatusBadge tone={profile.mfaEnabled ? 'success' : 'neutral'}>
                {profile.mfaEnabled ? 'Enabled (TOTP)' : 'SMS OTP / Password'}
              </StatusBadge>
            </dd>
          </div>
          {profile.email && (
            <div>
              <dt className="text-xs text-zinc-500 dark:text-zinc-400">Email</dt>
              <dd className="mt-1 font-medium">{profile.email}</dd>
            </div>
          )}
          {profile.registrationNumber && (
            <div>
              <dt className="text-xs text-zinc-500 dark:text-zinc-400">Registration Number</dt>
              <dd className="mt-1 font-mono font-medium">{profile.registrationNumber}</dd>
            </div>
          )}
          {profile.centre && (
            <div>
              <dt className="text-xs text-zinc-500 dark:text-zinc-400">Assigned Centre</dt>
              <dd className="mt-1 font-medium">
                {profile.centre.code} — {profile.centre.name}
              </dd>
            </div>
          )}
          {profile.setterCode && (
            <div>
              <dt className="text-xs text-zinc-500 dark:text-zinc-400">Setter Identity & Specialty</dt>
              <dd className="mt-1 font-medium">
                <span className="font-mono">{profile.setterCode}</span> · {profile.subjectSpecialty}
              </dd>
            </div>
          )}
          {profile.trusteeSlot !== null && (
            <div>
              <dt className="text-xs text-zinc-500 dark:text-zinc-400">Independent Trustee Slot</dt>
              <dd className="mt-1 font-medium">Slot #{profile.trusteeSlot} of 5</dd>
            </div>
          )}
          <div>
            <dt className="text-xs text-zinc-500 dark:text-zinc-400">Account Created</dt>
            <dd className="mt-1 text-xs text-zinc-600 dark:text-zinc-400">
              {new Date(profile.createdAt).toLocaleString()}
            </dd>
          </div>
        </dl>
      </div>
    </div>
  );
}

export function AccountSettingsPanel() {
  const { theme, setTheme } = useTheme();
  const [form, setForm] = useState({ currentPassword: '', newPassword: '', confirmPassword: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (form.newPassword !== form.confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setBusy(true);
    try {
      await apiRequest('/api/auth/change-password', { method: 'POST', body: form });
      setForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
      setInfo('Password updated securely with Argon2id. Other active sessions were invalidated.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to update password.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Account Settings</h1>
        <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
          Manage your appearance preference and account credentials.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-4 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold">Appearance</h2>
          </div>
          <p className="mb-4 text-xs text-zinc-500 dark:text-zinc-400">
            Choose between a clean light workspace or a low-glare dark interface.
          </p>
          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setTheme('light')}
              className={`flex items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-medium transition-colors ${
                theme === 'light'
                  ? 'border-blue-600 bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                  : 'border-zinc-200 text-zinc-700 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800'
              }`}
            >
              <Sun className="h-4 w-4" />
              Light Mode
            </button>
            <button
              type="button"
              onClick={() => setTheme('dark')}
              className={`flex items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-medium transition-colors ${
                theme === 'dark'
                  ? 'border-blue-600 bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                  : 'border-zinc-200 text-zinc-700 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800'
              }`}
            >
              <Moon className="h-4 w-4" />
              Dark Mode
            </button>
          </div>
        </div>

        <div className="rounded-2xl border border-zinc-200 bg-white p-6 dark:border-zinc-800 dark:bg-[#17191e]">
          <div className="mb-4 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold">Change Password</h2>
          </div>
          {error && (
            <div className="mb-3 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
              {error}
            </div>
          )}
          {info && (
            <div className="mb-3 rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
              {info}
            </div>
          )}
          <form onSubmit={handleChangePassword} className="space-y-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                Current Password
              </label>
              <input
                type="password"
                required
                value={form.currentPassword}
                onChange={(e) => setForm({ ...form, currentPassword: e.target.value })}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                New Password (min 10 chars)
              </label>
              <input
                type="password"
                required
                minLength={10}
                value={form.newPassword}
                onChange={(e) => setForm({ ...form, newPassword: e.target.value })}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                Confirm New Password
              </label>
              <input
                type="password"
                required
                minLength={10}
                value={form.confirmPassword}
                onChange={(e) => setForm({ ...form, confirmPassword: e.target.value })}
                className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm outline-none focus:border-blue-500 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-700 disabled:opacity-50"
            >
              {busy ? 'Updating...' : 'Update Password'}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
