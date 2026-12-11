import React, { useEffect, useState } from 'react';
import { Building2, FileText, GraduationCap, KeyRound, Moon, Settings2, ShieldCheck, Sun } from 'lucide-react';
import { StudentPortal } from './portals/StudentPortal.tsx';
import { ConductorPortal } from './portals/ConductorPortal.tsx';
import { TrusteePortal } from './portals/TrusteePortal.tsx';
import { AdminPortal } from './portals/AdminPortal.tsx';
import { SetterPortal } from './portals/SetterPortal.tsx';
import { ThemeProvider, useTheme } from './components/ThemeContext.tsx';

type PortalKey = 'home' | 'student' | 'conductor' | 'trustee' | 'admin' | 'setter';

function pathToPortal(pathname: string): PortalKey {
  const seg = pathname.replace(/\/+$/, '').toLowerCase();
  if (seg === '/student') return 'student';
  if (seg === '/conductor') return 'conductor';
  if (seg === '/trustee') return 'trustee';
  if (seg === '/setter') return 'setter';
  if (seg === '/admin') return 'admin';
  return 'home';
}

function AppContent() {
  const { theme, toggleTheme } = useTheme();
  const [portal, setPortal] = useState<PortalKey>(() => pathToPortal(window.location.pathname));

  useEffect(() => {
    const onPop = () => setPortal(pathToPortal(window.location.pathname));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  function navigatePortal(next: PortalKey) {
    const targetPath = next === 'home' ? '/' : `/${next}`;
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
    setPortal(next);
  }

  if (portal === 'student') return <StudentPortal onBack={() => navigatePortal('home')} />;
  if (portal === 'conductor') return <ConductorPortal onBack={() => navigatePortal('home')} />;
  if (portal === 'trustee') return <TrusteePortal onBack={() => navigatePortal('home')} />;
  if (portal === 'admin') return <AdminPortal onBack={() => navigatePortal('home')} />;
  if (portal === 'setter') return <SetterPortal onBack={() => navigatePortal('home')} />;

  const portals = [
    {
      key: 'student' as const,
      title: 'Student Portal',
      description:
        'SMS OTP verification, server-timed examination workspace, automatic answer saving, and immutable submission confirmation.',
      icon: GraduationCap,
      badge: 'SMS OTP + Auto-Save',
    },
    {
      key: 'conductor' as const,
      title: 'Conductor Portal',
      description:
        'Centre-isolated attendance verification, readiness checks, and incident reporting with zero paper access.',
      icon: Building2,
      badge: 'Metadata Only',
    },
    {
      key: 'trustee' as const,
      title: 'Independent Trustee Portal',
      description:
        '3-of-5 threshold release authorization, SHA-256 verification, and emergency lockdown recovery voting.',
      icon: KeyRound,
      badge: 'TOTP MFA + 3-of-5',
    },
    {
      key: 'setter' as const,
      title: 'Question Setter Portal',
      description:
        'Isolated question-bank submissions (max 75/setter across 10 topics) with first-time account activation.',
      icon: FileText,
      badge: '45 Setters',
    },
    {
      key: 'admin' as const,
      title: 'Administrator Console',
      description:
        '500-centre governance, 90-question paper generation, offline release tokens, leak monitoring, and audit logs.',
      icon: Settings2,
      badge: 'Governance Console',
    },
  ];

  return (
    <div className="min-h-screen bg-[#f9fafb] text-zinc-900 transition-colors dark:bg-[#0d0f12] dark:text-zinc-100">
      <header className="border-b border-zinc-200 bg-white dark:border-zinc-800 dark:bg-[#13151a]">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-blue-600 text-white">
              <ShieldCheck className="h-4.5 w-4.5" />
            </div>
            <span className="text-sm font-semibold tracking-tight">AegisExam</span>
          </div>
          <button
            type="button"
            onClick={toggleTheme}
            aria-label="Toggle theme"
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-200 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 transition-colors hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:bg-zinc-800"
          >
            {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            {theme === 'dark' ? 'Light' : 'Dark'}
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-14 sm:px-6">
        <div className="mb-10 max-w-2xl space-y-3">
          <div className="inline-flex items-center gap-2 rounded-full border border-blue-200 bg-blue-50 px-3 py-1 text-xs font-medium text-blue-700 dark:border-blue-800/70 dark:bg-blue-950/60 dark:text-blue-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            Secure Examination Management & Paper Protection
          </div>
          <h1 className="text-3xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
            Choose your workspace
          </h1>
          <p className="text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">
            Role-isolated access enforced by server sessions and cryptographic verification. Examination papers remain
            envelope-encrypted with AES-256-GCM until authorized by a 3-of-5 independent trustee quorum.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {portals.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => navigatePortal(item.key)}
                className="group flex flex-col justify-between rounded-2xl border border-zinc-200 bg-white p-5 text-left transition-all hover:border-blue-400 hover:shadow-sm dark:border-zinc-800 dark:bg-[#17191e] dark:hover:border-blue-500/70"
              >
                <div>
                  <div className="mb-4 flex items-center justify-between">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
                      <Icon className="h-4.5 w-4.5" />
                    </div>
                    <span className="rounded-full border border-zinc-200 bg-zinc-50 px-2.5 py-0.5 text-[11px] font-medium text-zinc-600 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-400">
                      {item.badge}
                    </span>
                  </div>
                  <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">{item.title}</h2>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-600 dark:text-zinc-400">{item.description}</p>
                </div>
                <div className="mt-5 text-xs font-medium text-blue-600 group-hover:underline dark:text-blue-400">
                  Continue →
                </div>
              </button>
            );
          })}
        </div>
      </main>
    </div>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <AppContent />
    </ThemeProvider>
  );
}

export default App;
